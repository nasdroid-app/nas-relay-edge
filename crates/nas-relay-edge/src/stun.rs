use std::net::{SocketAddr, SocketAddrV4};

use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Default UDP STUN listen address when `NAS_RELAY_STUN_LISTEN` is unset.
pub const DEFAULT_STUN_LISTEN: &str = "0.0.0.0:3478";

/// Fixed RFC 5389 STUN header length in bytes.
pub const STUN_HEADER_LEN: usize = 20;

/// RFC 5389 fixed magic cookie (`0x2112A442`).
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
pub const STUN_MAGIC_COOKIE_BYTES: [u8; 4] = STUN_MAGIC_COOKIE.to_be_bytes();
const STUN_MAGIC_COOKIE_HIGH16: u16 = (STUN_MAGIC_COOKIE >> 16) as u16;

/// STUN message types (RFC 5389 Section 6).
pub const MSG_TYPE_BINDING_REQUEST: u16 = 0x0001;
pub const MSG_TYPE_BINDING_SUCCESS_RESPONSE: u16 = 0x0101;

/// STUN attribute types (RFC 5389 Section 15).
pub const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// STUN address families (RFC 5389 Section 15.1).
pub const FAMILY_IPV4: u8 = 0x01;
pub const FAMILY_IPV6: u8 = 0x02;

/// Maximum serialized Binding Success Response length:
/// 20-byte header + 24-byte IPv6 XOR-MAPPED-ADDRESS + 24-byte IPv6 MAPPED-ADDRESS.
const MAX_STUN_RESPONSE_LEN: usize = STUN_HEADER_LEN + 24 + 24;

/// Receive buffer size for incoming UDP STUN datagrams.
const MAX_STUN_DATAGRAM_LEN: usize = 2048;

/// Stack-allocated STUN Binding Success Response packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StunResponse {
    buf: [u8; MAX_STUN_RESPONSE_LEN],
    len: usize,
}

impl StunResponse {
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Parses `NAS_RELAY_STUN_LISTEN`.
///
/// - `None` (env unset) defaults to [`DEFAULT_STUN_LISTEN`] (`0.0.0.0:3478`).
/// - Empty string `""`, `"off"`, or `"none"` (case-insensitive) disables STUN (`Ok(None)`).
/// - Any other value is parsed as a `SocketAddr`.
pub fn parse_stun_listen_env(raw: Option<&str>) -> Result<Option<SocketAddr>, String> {
    let Some(val) = raw else {
        let default_addr: SocketAddr = DEFAULT_STUN_LISTEN
            .parse()
            .expect("DEFAULT_STUN_LISTEN must be a valid SocketAddr");
        return Ok(Some(default_addr));
    };

    let trimmed = val.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("off")
        || trimmed.eq_ignore_ascii_case("none")
    {
        return Ok(None);
    }

    trimmed
        .parse::<SocketAddr>()
        .map(Some)
        .map_err(|err| format!("invalid NAS_RELAY_STUN_LISTEN `{trimmed}`: {err}"))
}

/// Validates an incoming UDP datagram as an RFC 5389 STUN Binding Request (`0x0001`).
///
/// Returns the 12-byte transaction ID on success, or `None` if the packet is malformed,
/// has a non-zero top-2-bit prefix, uses a non-Binding message type, lacks the RFC 5389
/// magic cookie, has an unaligned or out-of-bounds message length, or contains malformed
/// TLV attribute framing.
pub fn parse_binding_request(packet: &[u8]) -> Option<[u8; 12]> {
    if packet.len() < STUN_HEADER_LEN {
        return None;
    }

    // RFC 5389 Section 6: The most significant 2 bits of every STUN message MUST be zeroes.
    if (packet[0] & 0xC0) != 0 {
        return None;
    }

    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    if msg_type != MSG_TYPE_BINDING_REQUEST {
        return None;
    }

    let msg_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    // RFC 5389 Section 6: Message length must be 4-byte aligned and match UDP payload bounds.
    if (msg_len & 0x03) != 0 {
        return None;
    }
    if packet.len() != STUN_HEADER_LEN.checked_add(msg_len)? {
        return None;
    }

    if packet[4..8] != STUN_MAGIC_COOKIE_BYTES {
        return None;
    }

    // Validate TLV attribute framing so corrupted trailing bytes are rejected while valid
    // client attributes (e.g. SOFTWARE, FINGERPRINT) are tolerated.
    let attrs = &packet[STUN_HEADER_LEN..];
    let mut offset = 0usize;
    while offset < attrs.len() {
        if offset + 4 > attrs.len() {
            return None;
        }
        let attr_len = u16::from_be_bytes([attrs[offset + 2], attrs[offset + 3]]) as usize;
        let padded_len = (attr_len + 3) & !3;
        let next = offset.checked_add(4)?.checked_add(padded_len)?;
        if next > attrs.len() {
            return None;
        }
        offset = next;
    }

    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&packet[8..20]);
    Some(tx_id)
}

/// Normalizes IPv4-mapped IPv6 peer addresses (`::ffff:a.b.c.d`) on dual-stack sockets
/// back to native IPv4 so IPv4 clients receive an IPv4 reflexive address.
fn normalize_peer_addr(peer: SocketAddr) -> SocketAddr {
    match peer {
        SocketAddr::V4(_) => peer,
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => peer,
        },
    }
}

fn encode_xor_mapped_address(out: &mut [u8], peer: SocketAddr, tx_id: &[u8; 12]) -> usize {
    let xport = peer.port() ^ STUN_MAGIC_COOKIE_HIGH16;
    out[0..2].copy_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    match peer {
        SocketAddr::V4(v4) => {
            out[2..4].copy_from_slice(&8u16.to_be_bytes());
            out[4] = 0x00;
            out[5] = FAMILY_IPV4;
            out[6..8].copy_from_slice(&xport.to_be_bytes());
            let octets = v4.ip().octets();
            for i in 0..4 {
                out[8 + i] = octets[i] ^ STUN_MAGIC_COOKIE_BYTES[i];
            }
            12
        }
        SocketAddr::V6(v6) => {
            out[2..4].copy_from_slice(&20u16.to_be_bytes());
            out[4] = 0x00;
            out[5] = FAMILY_IPV6;
            out[6..8].copy_from_slice(&xport.to_be_bytes());
            let octets = v6.ip().octets();
            for i in 0..4 {
                out[8 + i] = octets[i] ^ STUN_MAGIC_COOKIE_BYTES[i];
            }
            for i in 0..12 {
                out[12 + i] = octets[4 + i] ^ tx_id[i];
            }
            24
        }
    }
}

fn encode_mapped_address(out: &mut [u8], peer: SocketAddr) -> usize {
    out[0..2].copy_from_slice(&ATTR_MAPPED_ADDRESS.to_be_bytes());
    match peer {
        SocketAddr::V4(v4) => {
            out[2..4].copy_from_slice(&8u16.to_be_bytes());
            out[4] = 0x00;
            out[5] = FAMILY_IPV4;
            out[6..8].copy_from_slice(&v4.port().to_be_bytes());
            out[8..12].copy_from_slice(&v4.ip().octets());
            12
        }
        SocketAddr::V6(v6) => {
            out[2..4].copy_from_slice(&20u16.to_be_bytes());
            out[4] = 0x00;
            out[5] = FAMILY_IPV6;
            out[6..8].copy_from_slice(&v6.port().to_be_bytes());
            out[8..24].copy_from_slice(&v6.ip().octets());
            24
        }
    }
}

/// Encodes an RFC 5389 Binding Success Response (`0x0101`) containing both
/// `XOR-MAPPED-ADDRESS` (`0x0020`) and `MAPPED-ADDRESS` (`0x0001`).
pub fn build_binding_response(tx_id: &[u8; 12], peer: SocketAddr) -> StunResponse {
    let peer = normalize_peer_addr(peer);
    let mut buf = [0u8; MAX_STUN_RESPONSE_LEN];
    let mut offset = STUN_HEADER_LEN;

    offset += encode_xor_mapped_address(&mut buf[offset..], peer, tx_id);
    offset += encode_mapped_address(&mut buf[offset..], peer);

    let body_len = (offset - STUN_HEADER_LEN) as u16;
    buf[0..2].copy_from_slice(&MSG_TYPE_BINDING_SUCCESS_RESPONSE.to_be_bytes());
    buf[2..4].copy_from_slice(&body_len.to_be_bytes());
    buf[4..8].copy_from_slice(&STUN_MAGIC_COOKIE_BYTES);
    buf[8..20].copy_from_slice(tx_id);

    StunResponse { buf, len: offset }
}

/// Processes a single incoming UDP datagram and returns the STUN response if valid.
pub fn handle_stun_datagram(packet: &[u8], peer: SocketAddr) -> Option<StunResponse> {
    let tx_id = parse_binding_request(packet)?;
    Some(build_binding_response(&tx_id, peer))
}

/// Binds a UDP socket on `addr` and spawns the RFC 5389 STUN Binding responder loop.
///
/// Malformed or non-STUN UDP datagrams are silently ignored; transient per-packet socket
/// errors never terminate the responder task. Stops cleanly when `shutdown` is cancelled.
pub async fn spawn_stun_server(
    addr: SocketAddr,
    shutdown: CancellationToken,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    let socket = UdpSocket::bind(addr).await?;
    let bound_addr = socket.local_addr()?;
    tracing::info!(listen = %bound_addr, "nas-relay-edge UDP STUN responder started");

    let handle = tokio::spawn(async move {
        let mut buf = [0u8; MAX_STUN_DATAGRAM_LEN];
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => {
                    tracing::info!(listen = %bound_addr, "nas-relay-edge UDP STUN responder shutting down");
                    break;
                }
                recv = socket.recv_from(&mut buf) => {
                    match recv {
                        Ok((n, peer)) => {
                            if let Some(resp) = handle_stun_datagram(&buf[..n], peer) {
                                if let Err(err) = socket.send_to(resp.as_bytes(), peer).await {
                                    tracing::debug!(peer = %peer, error = %err, "STUN send_to failed");
                                }
                            }
                        }
                        Err(err) => {
                            tracing::warn!(listen = %bound_addr, error = %err, "STUN recv_from error");
                        }
                    }
                }
            }
        }
    });

    Ok((bound_addr, handle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};
    use std::time::Duration;

    fn make_binding_request(tx_id: [u8; 12]) -> [u8; 20] {
        let mut req = [0u8; 20];
        req[0..2].copy_from_slice(&MSG_TYPE_BINDING_REQUEST.to_be_bytes());
        req[2..4].copy_from_slice(&0u16.to_be_bytes());
        req[4..8].copy_from_slice(&STUN_MAGIC_COOKIE_BYTES);
        req[8..20].copy_from_slice(&tx_id);
        req
    }

    #[derive(Debug, PartialEq, Eq)]
    struct DecodedResponse {
        msg_type: u16,
        magic_cookie: [u8; 4],
        tx_id: [u8; 12],
        xor_mapped: Option<SocketAddr>,
        mapped: Option<SocketAddr>,
    }

    fn decode_binding_response(packet: &[u8]) -> Result<DecodedResponse, String> {
        if packet.len() < STUN_HEADER_LEN {
            return Err(format!("response too short: {}", packet.len()));
        }
        if (packet[0] & 0xC0) != 0 {
            return Err("top 2 bits of STUN response are non-zero".to_string());
        }
        let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
        let msg_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
        if (msg_len & 0x03) != 0 {
            return Err(format!("unaligned message length: {msg_len}"));
        }
        if packet.len() != STUN_HEADER_LEN + msg_len {
            return Err(format!(
                "length mismatch: packet={} expected={}",
                packet.len(),
                STUN_HEADER_LEN + msg_len
            ));
        }

        let mut magic_cookie = [0u8; 4];
        magic_cookie.copy_from_slice(&packet[4..8]);
        let mut tx_id = [0u8; 12];
        tx_id.copy_from_slice(&packet[8..20]);

        let mut xor_mapped = None;
        let mut mapped = None;

        let attrs = &packet[STUN_HEADER_LEN..];
        let mut offset = 0usize;
        while offset < attrs.len() {
            if offset + 4 > attrs.len() {
                return Err("truncated attribute header".to_string());
            }
            let attr_type = u16::from_be_bytes([attrs[offset], attrs[offset + 1]]);
            let attr_len = u16::from_be_bytes([attrs[offset + 2], attrs[offset + 3]]) as usize;
            let val_start = offset + 4;
            let val_end = val_start + attr_len;
            let padded_len = (attr_len + 3) & !3;
            if val_start + padded_len > attrs.len() {
                return Err("truncated attribute value".to_string());
            }
            let val = &attrs[val_start..val_end];

            match attr_type {
                ATTR_XOR_MAPPED_ADDRESS => {
                    if val.len() < 4 || val[0] != 0 {
                        return Err("invalid XOR-MAPPED-ADDRESS header".to_string());
                    }
                    let xport = u16::from_be_bytes([val[2], val[3]]);
                    let port = xport ^ STUN_MAGIC_COOKIE_HIGH16;
                    let addr = match val[1] {
                        FAMILY_IPV4 => {
                            if val.len() != 8 {
                                return Err("invalid IPv4 XOR-MAPPED-ADDRESS length".to_string());
                            }
                            let mut ip = [0u8; 4];
                            for i in 0..4 {
                                ip[i] = val[4 + i] ^ magic_cookie[i];
                            }
                            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip), port))
                        }
                        FAMILY_IPV6 => {
                            if val.len() != 20 {
                                return Err("invalid IPv6 XOR-MAPPED-ADDRESS length".to_string());
                            }
                            let mut ip = [0u8; 16];
                            for i in 0..4 {
                                ip[i] = val[4 + i] ^ magic_cookie[i];
                            }
                            for i in 0..12 {
                                ip[4 + i] = val[8 + i] ^ tx_id[i];
                            }
                            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(ip), port, 0, 0))
                        }
                        other => return Err(format!("unknown address family: {other}")),
                    };
                    xor_mapped = Some(addr);
                }
                ATTR_MAPPED_ADDRESS => {
                    if val.len() < 4 || val[0] != 0 {
                        return Err("invalid MAPPED-ADDRESS header".to_string());
                    }
                    let port = u16::from_be_bytes([val[2], val[3]]);
                    let addr = match val[1] {
                        FAMILY_IPV4 => {
                            if val.len() != 8 {
                                return Err("invalid IPv4 MAPPED-ADDRESS length".to_string());
                            }
                            let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
                            SocketAddr::V4(SocketAddrV4::new(ip, port))
                        }
                        FAMILY_IPV6 => {
                            if val.len() != 20 {
                                return Err("invalid IPv6 MAPPED-ADDRESS length".to_string());
                            }
                            let mut ip = [0u8; 16];
                            ip.copy_from_slice(&val[4..20]);
                            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(ip), port, 0, 0))
                        }
                        other => return Err(format!("unknown address family: {other}")),
                    };
                    mapped = Some(addr);
                }
                _ => {}
            }

            offset = val_start + padded_len;
        }

        Ok(DecodedResponse {
            msg_type,
            magic_cookie,
            tx_id,
            xor_mapped,
            mapped,
        })
    }

    #[test]
    fn parse_stun_listen_env_handles_default_disable_and_custom() {
        assert_eq!(
            parse_stun_listen_env(None).unwrap(),
            Some("0.0.0.0:3478".parse().unwrap())
        );
        assert_eq!(parse_stun_listen_env(Some("")).unwrap(), None);
        assert_eq!(parse_stun_listen_env(Some("   ")).unwrap(), None);
        assert_eq!(parse_stun_listen_env(Some("off")).unwrap(), None);
        assert_eq!(parse_stun_listen_env(Some("OFF")).unwrap(), None);
        assert_eq!(parse_stun_listen_env(Some("none")).unwrap(), None);
        assert_eq!(parse_stun_listen_env(Some(" None ")).unwrap(), None);
        assert_eq!(
            parse_stun_listen_env(Some("127.0.0.1:13478")).unwrap(),
            Some("127.0.0.1:13478".parse().unwrap())
        );
        assert_eq!(
            parse_stun_listen_env(Some("[::]:3478")).unwrap(),
            Some("[::]:3478".parse().unwrap())
        );
        assert!(parse_stun_listen_env(Some("not-an-addr")).is_err());
    }

    #[test]
    fn ipv4_xor_mapped_and_mapped_match_rfc5769_vector() {
        // RFC 5769 Section 2.2 test vector: 192.0.2.1:32853
        let tx_id: [u8; 12] = [
            0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
        ];
        let peer: SocketAddr = "192.0.2.1:32853".parse().unwrap();
        let req = make_binding_request(tx_id);

        let resp = handle_stun_datagram(&req, peer).expect("valid IPv4 STUN request");
        let bytes = resp.as_bytes();
        assert_eq!(bytes.len(), 44);
        assert_eq!(&bytes[0..2], &[0x01, 0x01]);
        assert_eq!(&bytes[2..4], &[0x00, 0x18]);
        assert_eq!(&bytes[4..8], &STUN_MAGIC_COOKIE_BYTES);
        assert_eq!(&bytes[8..20], &tx_id);

        // Exact RFC 5769 XOR-MAPPED-ADDRESS wire bytes for 192.0.2.1:32853
        assert_eq!(
            &bytes[20..32],
            &[0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43]
        );
        // Exact MAPPED-ADDRESS wire bytes for 192.0.2.1:32853
        assert_eq!(
            &bytes[32..44],
            &[0x00, 0x01, 0x00, 0x08, 0x00, 0x01, 0x80, 0x55, 0xc0, 0x00, 0x02, 0x01]
        );

        let decoded = decode_binding_response(bytes).unwrap();
        assert_eq!(decoded.msg_type, MSG_TYPE_BINDING_SUCCESS_RESPONSE);
        assert_eq!(decoded.magic_cookie, STUN_MAGIC_COOKIE_BYTES);
        assert_eq!(decoded.tx_id, tx_id);
        assert_eq!(decoded.xor_mapped, Some(peer));
        assert_eq!(decoded.mapped, Some(peer));
    }

    #[test]
    fn ipv6_xor_mapped_and_mapped_match_rfc5769_vector() {
        // RFC 5769 Section 2.2 IPv6 test vector: [2001:db8:1234:5678:11:2233:4455:6677]:32853
        let tx_id: [u8; 12] = [
            0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
        ];
        let peer: SocketAddr = "[2001:db8:1234:5678:11:2233:4455:6677]:32853"
            .parse()
            .unwrap();
        let req = make_binding_request(tx_id);

        let resp = handle_stun_datagram(&req, peer).expect("valid IPv6 STUN request");
        let bytes = resp.as_bytes();
        assert_eq!(bytes.len(), 68);
        assert_eq!(&bytes[0..2], &[0x01, 0x01]);
        assert_eq!(&bytes[2..4], &[0x00, 0x30]);
        assert_eq!(&bytes[4..8], &STUN_MAGIC_COOKIE_BYTES);
        assert_eq!(&bytes[8..20], &tx_id);

        // Exact RFC 5769 IPv6 XOR-MAPPED-ADDRESS wire bytes
        assert_eq!(
            &bytes[20..44],
            &[
                0x00, 0x20, 0x00, 0x14, 0x00, 0x02, 0xa1, 0x47, 0x01, 0x13, 0xa9, 0xfa, 0xa5,
                0xd3, 0xf1, 0x79, 0xbc, 0x25, 0xf4, 0xb5, 0xbe, 0xd2, 0xb9, 0xd9,
            ]
        );

        let decoded = decode_binding_response(bytes).unwrap();
        assert_eq!(decoded.msg_type, MSG_TYPE_BINDING_SUCCESS_RESPONSE);
        assert_eq!(decoded.magic_cookie, STUN_MAGIC_COOKIE_BYTES);
        assert_eq!(decoded.tx_id, tx_id);
        assert_eq!(decoded.xor_mapped, Some(peer));
        assert_eq!(decoded.mapped, Some(peer));
    }

    #[test]
    fn ipv4_mapped_ipv6_peer_is_normalized_to_ipv4() {
        let tx_id = [0x11u8; 12];
        let req = make_binding_request(tx_id);
        let mapped_v6: SocketAddr = "[::ffff:203.0.113.9]:54321".parse().unwrap();
        let expected_v4: SocketAddr = "203.0.113.9:54321".parse().unwrap();

        let resp = handle_stun_datagram(&req, mapped_v6).unwrap();
        let decoded = decode_binding_response(resp.as_bytes()).unwrap();
        assert_eq!(decoded.xor_mapped, Some(expected_v4));
        assert_eq!(decoded.mapped, Some(expected_v4));
    }

    #[test]
    fn binding_request_with_padded_optional_attributes_is_accepted() {
        let tx_id = [0x42u8; 12];
        let mut req = Vec::from(make_binding_request(tx_id));
        // SOFTWARE (0x8022), length = 7 ("webrtc1"), padded to 8 bytes (+1 zero byte) => 12 bytes
        req[2..4].copy_from_slice(&12u16.to_be_bytes());
        req.extend_from_slice(&0x8022u16.to_be_bytes());
        req.extend_from_slice(&7u16.to_be_bytes());
        req.extend_from_slice(b"webrtc1");
        req.push(0x00);

        let peer: SocketAddr = "198.51.100.7:41234".parse().unwrap();
        let resp = handle_stun_datagram(&req, peer).expect("valid request with SOFTWARE attr");
        let decoded = decode_binding_response(resp.as_bytes()).unwrap();
        assert_eq!(decoded.tx_id, tx_id);
        assert_eq!(decoded.xor_mapped, Some(peer));
        assert_eq!(decoded.mapped, Some(peer));
    }

    #[test]
    fn malformed_and_non_binding_datagrams_are_rejected() {
        let valid_tx = [0x99u8; 12];
        let base = make_binding_request(valid_tx);
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();

        // 1. Empty & truncated packets
        assert!(handle_stun_datagram(&[], peer).is_none());
        assert!(handle_stun_datagram(&base[..19], peer).is_none());

        // 2. Top 2 bits non-zero (e.g. DTLS/RTP/QUIC multiplexed packet)
        let mut bad_top_bits = base;
        bad_top_bits[0] |= 0x80;
        assert!(handle_stun_datagram(&bad_top_bits, peer).is_none());

        // 3. Wrong message type (Binding Response 0x0101 or Indication 0x0011)
        let mut response_as_req = base;
        response_as_req[0..2].copy_from_slice(&MSG_TYPE_BINDING_SUCCESS_RESPONSE.to_be_bytes());
        assert!(handle_stun_datagram(&response_as_req, peer).is_none());

        let mut indication = base;
        indication[0..2].copy_from_slice(&0x0011u16.to_be_bytes());
        assert!(handle_stun_datagram(&indication, peer).is_none());

        // 4. Wrong magic cookie (e.g. legacy RFC 3489)
        let mut bad_cookie = base;
        bad_cookie[4..8].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
        assert!(handle_stun_datagram(&bad_cookie, peer).is_none());

        // 5. Declared message length not 4-byte aligned
        let mut unaligned = Vec::from(base);
        unaligned[2..4].copy_from_slice(&2u16.to_be_bytes());
        unaligned.extend_from_slice(&[0x00, 0x00]);
        assert!(handle_stun_datagram(&unaligned, peer).is_none());

        // 6. Declared message length exceeds packet size (truncated body)
        let mut truncated_body = Vec::from(base);
        truncated_body[2..4].copy_from_slice(&8u16.to_be_bytes());
        truncated_body.extend_from_slice(&[0x00; 4]);
        assert!(handle_stun_datagram(&truncated_body, peer).is_none());

        // 7. Extra trailing bytes beyond declared message length
        let mut trailing = Vec::from(base);
        trailing.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        assert!(handle_stun_datagram(&trailing, peer).is_none());

        // 8. Truncated TLV attribute length inside aligned body
        let mut bad_tlv = Vec::from(base);
        bad_tlv[2..4].copy_from_slice(&4u16.to_be_bytes());
        bad_tlv.extend_from_slice(&[0x80, 0x22, 0x00, 0x08]); // claims 8 bytes, 0 present
        assert!(handle_stun_datagram(&bad_tlv, peer).is_none());
    }

    #[tokio::test]
    async fn udp_stun_server_replies_ipv4_and_ignores_malformed_datagrams() {
        let shutdown = CancellationToken::new();
        let (server_addr, server_handle) =
            spawn_stun_server("127.0.0.1:0".parse().unwrap(), shutdown.clone())
                .await
                .unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();

        // Send a barrage of malformed / non-STUN datagrams first — server must ignore all
        // without crashing or sending any bogus reply.
        let mut wrong_cookie = make_binding_request([0x01; 12]);
        wrong_cookie[4..8].copy_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        let mut non_binding = make_binding_request([0x02; 12]);
        non_binding[0..2].copy_from_slice(&0x0003u16.to_be_bytes());

        let garbage_packets: [&[u8]; 5] = [
            b"hello world",
            &[0x00, 0x01, 0x00, 0x00],
            &wrong_cookie,
            &non_binding,
            &[0xff; 32],
        ];
        for pkt in garbage_packets {
            client.send_to(pkt, server_addr).await.unwrap();
        }

        // Confirm no stray response arrives for garbage datagrams.
        let mut recv_buf = [0u8; 512];
        let unexpected =
            tokio::time::timeout(Duration::from_millis(80), client.recv_from(&mut recv_buf)).await;
        assert!(
            unexpected.is_err(),
            "malformed datagrams must be silently ignored"
        );

        // Now send a valid RFC 5389 Binding Request and verify exact response.
        let tx_id: [u8; 12] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76,
        ];
        let req = make_binding_request(tx_id);
        client.send_to(&req, server_addr).await.unwrap();

        let (n, from) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut recv_buf))
            .await
            .expect("timed out waiting for STUN response")
            .unwrap();
        assert_eq!(from, server_addr);

        let decoded = decode_binding_response(&recv_buf[..n]).unwrap();
        assert_eq!(decoded.msg_type, MSG_TYPE_BINDING_SUCCESS_RESPONSE);
        assert_eq!(decoded.magic_cookie, STUN_MAGIC_COOKIE_BYTES);
        assert_eq!(decoded.tx_id, tx_id);
        assert_eq!(decoded.xor_mapped, Some(client_addr));
        assert_eq!(decoded.mapped, Some(client_addr));

        // Verify graceful shutdown via CancellationToken.
        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(2), server_handle)
            .await
            .expect("STUN server task did not exit on cancellation")
            .unwrap();
    }
}
