//! Binary multiplexing framing & strict HTTP request sanitization for the `"nas-data"` DataChannel.
//!
//! Wire format (matches WebUI `p2pTransport.ts` 1:1):
//! `[stream_id: u32 BE][frame_type: u8][payload]`
//! - `0x01 OPEN`:   UTF-8 JSON `{ "m": "GET"|"HEAD"|"PUT"|"POST", "p": "/api/...", "h"?: { ... } }`
//! - `0x02 HEAD`:   UTF-8 JSON `{ "s": <u16 status>, "h": { "<lowercase>": "<value>", ... } }`
//! - `0x03 DATA`:   raw binary payload chunk (outgoing capped so full DC message `<= 16_384` B)
//! - `0x04 END`:    empty payload (marks end of request body or end of response body)
//! - `0x05 CANCEL`: empty payload (immediately cancels stream & closes loopback TCP)
//! - `0x06 ERROR`:  UTF-8 error string

use std::collections::BTreeMap;

use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const DATA_CHANNEL_LABEL: &str = "nas-data";
pub const FRAME_HEADER_LEN: usize = 5;

/// Max total DataChannel message size emitted by Rust (`16_384` B = 16 KiB).
pub const MAX_OUTGOING_MESSAGE_BYTES: usize = 16_384;
/// Max payload bytes per outgoing `0x03 DATA` frame so `5 + payload <= 16_384` B.
pub const MAX_DATA_CHUNK_BYTES: usize = MAX_OUTGOING_MESSAGE_BYTES - FRAME_HEADER_LEN;
/// Max accepted incoming DataChannel frame size (handles 5-byte header + 16 KiB payload and SCTP headroom).
pub const MAX_INCOMING_FRAME_BYTES: usize = 256 * 1024;
/// Max accepted `0x01 OPEN` JSON payload size.
pub const MAX_OPEN_PAYLOAD_BYTES: usize = 16 * 1024;
/// Max accepted request path length.
pub const MAX_PATH_LEN: usize = 8192;
/// Max accepted header count on an `OPEN` frame.
pub const MAX_REQUEST_HEADERS: usize = 64;
/// Max accepted single header value length.
pub const MAX_HEADER_VALUE_LEN: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    Open = 0x01,
    Head = 0x02,
    Data = 0x03,
    End = 0x04,
    Cancel = 0x05,
    Error = 0x06,
}

impl FrameType {
    pub fn from_byte(b: u8) -> Result<Self, ProtocolError> {
        match b {
            0x01 => Ok(Self::Open),
            0x02 => Ok(Self::Head),
            0x03 => Ok(Self::Data),
            0x04 => Ok(Self::End),
            0x05 => Ok(Self::Cancel),
            0x06 => Ok(Self::Error),
            other => Err(ProtocolError::UnknownFrameType(other)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub stream_id: u32,
    pub frame_type: FrameType,
    pub payload: Bytes,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenPayload {
    pub m: String,
    pub p: String,
    #[serde(default)]
    pub h: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HeadPayload {
    pub s: u16,
    #[serde(default)]
    pub h: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedOpenRequest {
    pub method: &'static str,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub content_length: Option<u64>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("frame too short ({0} bytes)")]
    FrameTooShort(usize),
    #[error("frame too large ({0} bytes)")]
    FrameTooLarge(usize),
    #[error("unknown frame type 0x{0:02x}")]
    UnknownFrameType(u8),
    #[error("invalid OPEN JSON payload: {0}")]
    InvalidOpenJson(String),
    #[error("unsupported HTTP method: {0}")]
    UnsupportedMethod(String),
    #[error("invalid request path: {0}")]
    InvalidPath(String),
    #[error("invalid request header: {0}")]
    InvalidHeader(String),
}

pub fn encode_frame(stream_id: u32, frame_type: FrameType, payload: &[u8]) -> BytesMut {
    let mut buf = BytesMut::with_capacity(FRAME_HEADER_LEN + payload.len());
    buf.put_u32(stream_id);
    buf.put_u8(frame_type as u8);
    buf.put_slice(payload);
    buf
}

pub fn encode_head_frame(
    stream_id: u32,
    status: u16,
    headers: BTreeMap<String, String>,
) -> BytesMut {
    let json = serde_json::to_vec(&HeadPayload { s: status, h: headers })
        .unwrap_or_else(|_| format!(r#"{{"s":{status},"h":{{}}}}"#).into_bytes());
    encode_frame(stream_id, FrameType::Head, &json)
}

pub fn encode_error_frame(stream_id: u32, message: &str) -> BytesMut {
    let truncated = if message.len() > 1024 {
        let mut end = 1024;
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        &message[..end]
    } else {
        message
    };
    encode_frame(stream_id, FrameType::Error, truncated.as_bytes())
}

pub fn decode_frame(raw: &[u8]) -> Result<Frame, ProtocolError> {
    if raw.len() < FRAME_HEADER_LEN {
        return Err(ProtocolError::FrameTooShort(raw.len()));
    }
    if raw.len() > MAX_INCOMING_FRAME_BYTES {
        return Err(ProtocolError::FrameTooLarge(raw.len()));
    }
    let stream_id = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let frame_type = FrameType::from_byte(raw[4])?;
    let payload = Bytes::copy_from_slice(&raw[FRAME_HEADER_LEN..]);
    Ok(Frame {
        stream_id,
        frame_type,
        payload,
    })
}

pub fn validate_method(method: &str) -> Result<&'static str, ProtocolError> {
    match method.trim().to_ascii_uppercase().as_str() {
        "GET" => Ok("GET"),
        "HEAD" => Ok("HEAD"),
        "PUT" => Ok("PUT"),
        "POST" => Ok("POST"),
        other => Err(ProtocolError::UnsupportedMethod(other.to_string())),
    }
}

pub fn validate_api_path(path: &str) -> Result<(), ProtocolError> {
    if path.is_empty() || path.len() > MAX_PATH_LEN {
        return Err(ProtocolError::InvalidPath("empty or too long".to_string()));
    }
    if path.starts_with("//") {
        return Err(ProtocolError::InvalidPath("leading double slash".to_string()));
    }
    if !path.starts_with("/api/") {
        return Err(ProtocolError::InvalidPath("must start with /api/".to_string()));
    }
    if path.contains("..") {
        return Err(ProtocolError::InvalidPath("contains '..'".to_string()));
    }
    if path.contains('\\') {
        return Err(ProtocolError::InvalidPath("contains backslash".to_string()));
    }
    for b in path.bytes() {
        if b < 0x21 || b == 0x7f {
            return Err(ProtocolError::InvalidPath(
                "contains control or whitespace byte".to_string(),
            ));
        }
    }
    Ok(())
}

fn is_valid_http_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

pub fn is_valid_http_header_value(val: &str) -> bool {
    val.len() <= MAX_HEADER_VALUE_LEN
        && val
            .bytes()
            .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
}

fn is_stripped_request_header(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "host"
            | "cookie"
            | "x-nas-passcode"
            | "x-nasdroid-tunnel"
            | "x-nasdroid-relay"
            | "x-nasdroid-p2p"
            | "x-forwarded-for"
            | "x-forwarded-host"
            | "x-forwarded-proto"
            | "x-real-ip"
            | "forwarded"
            | "cf-connecting-ip"
            | "connection"
            | "proxy-connection"
            | "keep-alive"
            | "transfer-encoding"
            | "upgrade"
            | "te"
    )
}

pub fn is_hop_by_hop_response_header(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

pub fn parse_and_validate_open(payload: &[u8]) -> Result<ValidatedOpenRequest, ProtocolError> {
    if payload.len() > MAX_OPEN_PAYLOAD_BYTES {
        return Err(ProtocolError::InvalidOpenJson(
            "OPEN payload exceeds limit".to_string(),
        ));
    }
    let open: OpenPayload = serde_json::from_slice(payload)
        .map_err(|e| ProtocolError::InvalidOpenJson(e.to_string()))?;
    let method = validate_method(&open.m)?;
    validate_api_path(&open.p)?;
    if open.h.len() > MAX_REQUEST_HEADERS {
        return Err(ProtocolError::InvalidHeader("too many headers".to_string()));
    }

    let mut sanitized = Vec::with_capacity(open.h.len());
    let mut content_length: Option<u64> = None;

    for (raw_name, raw_val) in open.h {
        let name = raw_name.trim();
        let val = raw_val.trim();
        if !is_valid_http_header_name(name) {
            return Err(ProtocolError::InvalidHeader(format!(
                "invalid header name: {name}"
            )));
        }
        if !is_valid_http_header_value(val) {
            return Err(ProtocolError::InvalidHeader(format!(
                "invalid header value for {name}"
            )));
        }
        let lower = name.to_ascii_lowercase();
        if is_stripped_request_header(&lower) {
            continue;
        }
        if lower == "content-length" {
            let parsed = val.parse::<u64>().map_err(|_| {
                ProtocolError::InvalidHeader("invalid content-length".to_string())
            })?;
            if let Some(prev) = content_length {
                if prev != parsed {
                    return Err(ProtocolError::InvalidHeader(
                        "conflicting content-length headers".to_string(),
                    ));
                }
            } else {
                content_length = Some(parsed);
            }
            continue;
        }
        sanitized.push((lower, val.to_string()));
    }

    Ok(ValidatedOpenRequest {
        method,
        path: open.p,
        headers: sanitized,
        content_length,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_frame_encode_decode_roundtrip_and_bounds() {
        assert_eq!(MAX_DATA_CHUNK_BYTES + FRAME_HEADER_LEN, 16_384);

        let types = [
            (0u32, FrameType::Open, b"{\"m\":\"GET\",\"p\":\"/api/status\"}".as_slice()),
            (1u32, FrameType::Head, b"{\"s\":200,\"h\":{}}".as_slice()),
            (42u32, FrameType::Data, b"\x00\x01\x02hello".as_slice()),
            (0x0102_0304u32, FrameType::End, b"".as_slice()),
            (0xDEAD_BEEFu32, FrameType::Cancel, b"".as_slice()),
            (u32::MAX, FrameType::Error, b"boom".as_slice()),
        ];

        for (sid, ft, payload) in types {
            let encoded = encode_frame(sid, ft, payload);
            assert_eq!(encoded.len(), FRAME_HEADER_LEN + payload.len());
            assert_eq!(&encoded[..4], &sid.to_be_bytes());
            assert_eq!(encoded[4], ft as u8);

            let decoded = decode_frame(&encoded).expect("decode succeeds");
            assert_eq!(decoded.stream_id, sid);
            assert_eq!(decoded.frame_type, ft);
            assert_eq!(decoded.payload.as_ref(), payload);
        }

        // Reject truncated frames, unknown frame types, and oversized frames
        assert!(matches!(decode_frame(&[]), Err(ProtocolError::FrameTooShort(0))));
        assert!(matches!(
            decode_frame(&[0, 0, 0, 1]),
            Err(ProtocolError::FrameTooShort(4))
        ));
        assert!(matches!(
            decode_frame(&[0, 0, 0, 1, 0x00]),
            Err(ProtocolError::UnknownFrameType(0x00))
        ));
        assert!(matches!(
            decode_frame(&[0, 0, 0, 1, 0x07]),
            Err(ProtocolError::UnknownFrameType(0x07))
        ));
        let oversized = vec![0x03u8; MAX_INCOMING_FRAME_BYTES + 1];
        assert!(matches!(
            decode_frame(&oversized),
            Err(ProtocolError::FrameTooLarge(_))
        ));
    }

    #[test]
    fn path_validation_security_rules() {
        for good in [
            "/api/status",
            "/api/files/Videos/clip.mp4",
            "/api/hls/0123456789abcdef01234567/seg/0.m4s",
            "/api/upload/chunk/abc123?offset=4194304",
            "/api/dir?path=Photos%2F2026",
        ] {
            assert!(validate_api_path(good).is_ok(), "expected valid path: {good}");
        }

        for bad in [
            "",
            "/",
            "/etc/passwd",
            "/dav/file.txt",
            "//api/status",
            "///api/status",
            "/api/../etc/passwd",
            "/api/files/..",
            "/api/files/foo..bar",
            "/api/status\r\nX-Evil: 1",
            "/api/status\n",
            "/api/status\r",
            "/api/status\0",
            "/api/status HTTP/1.1",
            "/api/files\\secret",
            "http://127.0.0.1/api/status",
        ] {
            assert!(
                validate_api_path(bad).is_err(),
                "expected invalid path to be rejected: {bad:?}"
            );
        }
        let too_long = format!("/api/{}", "a".repeat(MAX_PATH_LEN));
        assert!(validate_api_path(&too_long).is_err());
    }

    #[test]
    fn open_payload_validates_methods_and_strips_spoofed_headers() {
        let mut h = BTreeMap::new();
        h.insert("Range".to_string(), "bytes=0-1023".to_string());
        h.insert("Content-Type".to_string(), "application/octet-stream".to_string());
        h.insert("Content-Length".to_string(), "4096".to_string());
        h.insert("Host".to_string(), "evil.test".to_string());
        h.insert("Cookie".to_string(), "nas_web_session=spoof".to_string());
        h.insert("X-NAS-Passcode".to_string(), "123456".to_string());
        h.insert("X-NASDroid-Tunnel".to_string(), "1".to_string());
        h.insert("X-NASDroid-Relay".to_string(), "official".to_string());
        h.insert("X-NASDroid-P2P".to_string(), "0".to_string());
        h.insert("X-Forwarded-For".to_string(), "1.2.3.4".to_string());
        h.insert("Connection".to_string(), "keep-alive".to_string());
        h.insert("Transfer-Encoding".to_string(), "chunked".to_string());

        let raw = serde_json::to_vec(&OpenPayload {
            m: "put".to_string(),
            p: "/api/upload/chunk/u1?offset=0".to_string(),
            h,
        })
        .unwrap();

        let parsed = parse_and_validate_open(&raw).expect("valid OPEN request");
        assert_eq!(parsed.method, "PUT");
        assert_eq!(parsed.content_length, Some(4096));
        assert_eq!(parsed.headers.len(), 2);
        assert!(parsed.headers.contains(&("range".to_string(), "bytes=0-1023".to_string())));
        assert!(parsed
            .headers
            .contains(&("content-type".to_string(), "application/octet-stream".to_string())));

        // Disallowed methods must fail
        for bad_method in ["DELETE", "CONNECT", "TRACE", "PATCH", "OPTIONS"] {
            let payload = serde_json::to_vec(&OpenPayload {
                m: bad_method.to_string(),
                p: "/api/status".to_string(),
                h: BTreeMap::new(),
            })
            .unwrap();
            assert!(matches!(
                parse_and_validate_open(&payload),
                Err(ProtocolError::UnsupportedMethod(_))
            ));
        }

        // CRLF header injection must fail
        let mut crlf_h = BTreeMap::new();
        crlf_h.insert("Range".to_string(), "bytes=0-1\r\nX-Injected: 1".to_string());
        let crlf_raw = serde_json::to_vec(&OpenPayload {
            m: "GET".to_string(),
            p: "/api/files/a.bin".to_string(),
            h: crlf_h,
        })
        .unwrap();
        assert!(matches!(
            parse_and_validate_open(&crlf_raw),
            Err(ProtocolError::InvalidHeader(_))
        ));
    }
}
