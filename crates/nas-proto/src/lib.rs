use std::collections::HashSet;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("invalid hex encoding: {0}")]
    Hex(#[from] hex::FromHexError),
    #[error("invalid key material")]
    InvalidKey,
    #[error("signature verification failed")]
    BadSignature,
    #[error("frame serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("frame too large: {0} bytes")]
    FrameTooLarge(usize),
    #[error("entitlement expired")]
    EntitlementExpired,
    #[error("entitlement bound to a different device")]
    EntitlementDeviceMismatch,
}

pub const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Current reverse-tunnel wire protocol version spoken by this build.
pub const TUNNEL_PROTOCOL_VERSION: u16 = 2;

/// Default wire protocol version assumed when legacy v1 frames omit `protocol_version` or
/// `server_protocol_version`.
pub fn default_protocol_version() -> u16 {
    1
}

/// Canonical tunnel capability tokens advertised in `AuthHello` and negotiated in `AuthOk`.
pub const CAP_TLS13: &str = "tls13";
pub const CAP_MUX_V1: &str = "mux_v1";
pub const CAP_ALIAS_V1: &str = "alias_v1";
pub const CAP_KEEPALIVE_V1: &str = "keepalive_v1";
/// Zero-overhead binary `StreamData` wire framing (`[len][0x01][stream_id BE][raw bytes]`),
/// eliminating base64 + JSON inflation (+36%) when both peers advertise this capability.
pub const CAP_BIN_DATA_V1: &str = "bin_data_v1";

/// Leading marker byte for binary `StreamData` wire frames (distinct from JSON `'{'` = `0x7B`).
pub const BIN_FRAME_STREAM_DATA: u8 = 0x01;

/// Default capabilities advertised by modern v2 tunnel clients.
pub fn default_client_capabilities() -> Vec<String> {
    vec![
        CAP_TLS13.to_string(),
        CAP_MUX_V1.to_string(),
        CAP_ALIAS_V1.to_string(),
        CAP_KEEPALIVE_V1.to_string(),
        CAP_BIN_DATA_V1.to_string(),
    ]
}

/// Default capabilities supported by modern v2 `relay-edge` servers.
pub fn default_server_capabilities() -> Vec<String> {
    vec![
        CAP_TLS13.to_string(),
        CAP_MUX_V1.to_string(),
        CAP_ALIAS_V1.to_string(),
        CAP_KEEPALIVE_V1.to_string(),
        CAP_BIN_DATA_V1.to_string(),
    ]
}

/// Compute the deduplicated capability intersection preserving `server` ordering.
/// Unknown future capabilities advertised by either peer are safely ignored.
pub fn negotiate_capabilities(client: &[String], server: &[String]) -> Vec<String> {
    let client_set: HashSet<&str> = client.iter().map(String::as_str).collect();
    let mut seen: HashSet<&str> = HashSet::new();
    let mut negotiated = Vec::new();
    for cap in server {
        let s = cap.as_str();
        if !s.is_empty() && client_set.contains(s) && seen.insert(s) {
            negotiated.push(cap.clone());
        }
    }
    negotiated
}

/// Locally generated zero-account cryptographic identity for a phone NAS node.
#[derive(Clone)]
pub struct MeshIdentity {
    pub mesh_id: String,
    pub device_id: String,
    signing_key: SigningKey,
}

impl MeshIdentity {
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let pub_bytes = signing_key.verifying_key().to_bytes();
        let mesh_hash = blake3::hash(&pub_bytes);
        let mesh_hex = hex::encode(&mesh_hash.as_bytes()[..8]);
        let dev_hash = blake3::hash(&[b"dev:", &pub_bytes[..]].concat());
        let dev_hex = hex::encode(&dev_hash.as_bytes()[..8]);
        Self {
            mesh_id: format!("mesh_{mesh_hex}"),
            device_id: format!("dev_{dev_hex}"),
            signing_key,
        }
    }

    pub fn from_secret_hex(secret_hex: &str) -> Result<Self, ProtoError> {
        let bytes = hex::decode(secret_hex)?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| ProtoError::InvalidKey)?;
        let signing_key = SigningKey::from_bytes(&arr);
        let pub_bytes = signing_key.verifying_key().to_bytes();
        let mesh_hash = blake3::hash(&pub_bytes);
        let mesh_hex = hex::encode(&mesh_hash.as_bytes()[..8]);
        let dev_hash = blake3::hash(&[b"dev:", &pub_bytes[..]].concat());
        let dev_hex = hex::encode(&dev_hash.as_bytes()[..8]);
        Ok(Self {
            mesh_id: format!("mesh_{mesh_hex}"),
            device_id: format!("dev_{dev_hex}"),
            signing_key,
        })
    }

    pub fn secret_hex(&self) -> String {
        hex::encode(self.signing_key.to_bytes())
    }

    pub fn pubkey_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_bytes())
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn sign_auth_hello(&self, cluster_epoch: u64, timestamp_unix: u64) -> ControlFrame {
        self.sign_auth_hello_with_caps(
            cluster_epoch,
            timestamp_unix,
            TUNNEL_PROTOCOL_VERSION,
            default_client_capabilities(),
        )
    }

    pub fn sign_auth_hello_with_caps(
        &self,
        cluster_epoch: u64,
        timestamp_unix: u64,
        protocol_version: u16,
        capabilities: Vec<String>,
    ) -> ControlFrame {
        let payload =
            auth_hello_signing_bytes(&self.mesh_id, &self.device_id, cluster_epoch, timestamp_unix);
        let sig = self.signing_key.sign(&payload);
        ControlFrame::AuthHello {
            mesh_id: self.mesh_id.clone(),
            device_id: self.device_id.clone(),
            pubkey_hex: self.pubkey_hex(),
            cluster_epoch,
            timestamp_unix,
            signature_hex: hex::encode(sig.to_bytes()),
            protocol_version,
            capabilities,
        }
    }
}

pub fn verify_auth_hello_signature(
    mesh_id: &str,
    device_id: &str,
    pubkey_hex: &str,
    cluster_epoch: u64,
    timestamp_unix: u64,
    signature_hex: &str,
) -> Result<VerifyingKey, ProtoError> {
    let pk_bytes = hex::decode(pubkey_hex)?;
    let pk_arr: [u8; 32] = pk_bytes.try_into().map_err(|_| ProtoError::InvalidKey)?;
    let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|_| ProtoError::InvalidKey)?;

    let sig_bytes = hex::decode(signature_hex)?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| ProtoError::BadSignature)?;
    let sig = Signature::from_bytes(&sig_arr);

    let msg = auth_hello_signing_bytes(mesh_id, device_id, cluster_epoch, timestamp_unix);
    vk.verify(&msg, &sig).map_err(|_| ProtoError::BadSignature)?;
    Ok(vk)
}

fn auth_hello_signing_bytes(
    mesh_id: &str,
    device_id: &str,
    cluster_epoch: u64,
    timestamp_unix: u64,
) -> Vec<u8> {
    format!("NASDROID_AUTH_V1:{mesh_id}:{device_id}:{cluster_epoch}:{timestamp_unix}").into_bytes()
}

/// Wire protocol control & data frames exchanged between phone `nasd` and cloud `relay-edge`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlFrame {
    AuthHello {
        mesh_id: String,
        device_id: String,
        pubkey_hex: String,
        cluster_epoch: u64,
        timestamp_unix: u64,
        signature_hex: String,
        #[serde(default = "default_protocol_version")]
        protocol_version: u16,
        #[serde(default)]
        capabilities: Vec<String>,
    },
    AuthOk {
        assigned_session_id: String,
        remaining_bytes: u64,
        #[serde(default = "default_protocol_version")]
        server_protocol_version: u16,
        #[serde(default)]
        negotiated_capabilities: Vec<String>,
    },
    AuthDenied {
        reason: String,
    },
    DataChunk {
        stream_id: u32,
        payload_b64: String,
    },
    StreamOpen {
        stream_id: u32,
        host: String,
        is_official_relay: bool,
    },
    StreamData {
        stream_id: u32,
        payload_b64: String,
    },
    StreamClose {
        stream_id: u32,
    },
    QuotaStatus {
        remaining_bytes: u64,
        bytes_metered_total: u64,
    },
    Ping {
        nonce: u64,
    },
    Pong {
        nonce: u64,
    },
}

/// Wire envelope carried over the 7443 reverse tunnel:
/// - `Control`: JSON-encoded `ControlFrame` (starts with `0x7B` `'{'`)
/// - `StreamDataBin`: binary multiplexed payload (`[0x01][stream_id: u32 BE][raw bytes]`),
///   used only when both peers negotiate [`CAP_BIN_DATA_V1`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireFrame {
    Control(ControlFrame),
    StreamDataBin { stream_id: u32, payload: Vec<u8> },
}

/// Encode frame as `[4-byte BE length][JSON payload]`.
pub fn encode_frame(frame: &ControlFrame) -> Result<Vec<u8>, ProtoError> {
    let json = serde_json::to_vec(frame)?;
    if json.len() > MAX_FRAME_BYTES {
        return Err(ProtoError::FrameTooLarge(json.len()));
    }
    let len = (json.len() as u32).to_be_bytes();
    let mut out = Vec::with_capacity(4 + json.len());
    out.extend_from_slice(&len);
    out.extend_from_slice(&json);
    Ok(out)
}

/// Encode either a JSON `ControlFrame` or a binary `StreamDataBin` wire frame.
pub fn encode_wire_frame(frame: &WireFrame) -> Result<Vec<u8>, ProtoError> {
    match frame {
        WireFrame::Control(ctrl) => encode_frame(ctrl),
        WireFrame::StreamDataBin { stream_id, payload } => {
            let body_len = 1 + 4 + payload.len();
            if body_len > MAX_FRAME_BYTES {
                return Err(ProtoError::FrameTooLarge(body_len));
            }
            let mut out = Vec::with_capacity(4 + body_len);
            out.extend_from_slice(&(body_len as u32).to_be_bytes());
            out.push(BIN_FRAME_STREAM_DATA);
            out.extend_from_slice(&stream_id.to_be_bytes());
            out.extend_from_slice(payload);
            Ok(out)
        }
    }
}

pub fn decode_frame_body(body: &[u8]) -> Result<ControlFrame, ProtoError> {
    if body.len() > MAX_FRAME_BYTES {
        return Err(ProtoError::FrameTooLarge(body.len()));
    }
    Ok(serde_json::from_slice(body)?)
}

/// Decode a frame body (without the 4-byte length prefix) into either a binary `StreamDataBin`
/// frame (when starting with `0x01`) or a standard JSON `ControlFrame`.
pub fn decode_wire_frame_body(body: &[u8]) -> Result<WireFrame, ProtoError> {
    if body.len() > MAX_FRAME_BYTES {
        return Err(ProtoError::FrameTooLarge(body.len()));
    }
    if body.first() == Some(&BIN_FRAME_STREAM_DATA) && body.len() >= 5 {
        let stream_id = u32::from_be_bytes([body[1], body[2], body[3], body[4]]);
        return Ok(WireFrame::StreamDataBin {
            stream_id,
            payload: body[5..].to_vec(),
        });
    }
    Ok(WireFrame::Control(decode_frame_body(body)?))
}

// =============================================================================
// Identity Ownership, Custom Alias Validation, Crockford Codes & Offline Entitlements
// =============================================================================

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Tier 1: Exact-match reserved infrastructure/generic words (prevents squatting
/// generic infra names while still allowing `my-cloud`, `alice-photos`, `lin-backup`).
const EXACT_RESERVED_ALIASES: &[&str] = &[
    "admin", "coord", "coordinator", "relay", "edge", "status", "portal", "official", "billing",
    "support", "account", "accounts", "login", "signin", "signup", "register", "verify",
    "security", "oauth", "system", "abuse", "report", "share", "update", "download", "downloads",
    "store", "dashboard", "console", "panel", "manage", "staging", "localhost", "cloud", "server",
    "proxy", "tunnel", "gateway", "router", "public", "private", "internal", "default", "guest",
    "owner", "checkout", "invoice", "payment", "wallet", "police", "customs", "health", "static",
    "assets", "media", "nasdroid", "domain", "domains", "certificate", "certs", "metrics",
    "telemetry", "feedback", "voucher", "license", "licenses", "upgrade", "pricing", "terms",
    "privacy", "legal", "about", "contact", "enterprise", "business", "forum", "community",
    "mirror", "mirrors", "backup", "backups", "files", "drive", "photos", "music", "video",
    "videos", "books",
];

/// Tier 2: High-risk brand substrings matched against hyphen-stripped raw and leetspeak-folded
/// (`1->l` and `1->i`) forms. (`xiaomi` is checked per-token in `BLOCKED_TOKENS` so common names
/// like `xiaoming` are not falsely blocked.)
const BRAND_SUBSTRINGS: &[&str] = &[
    // Own brand
    "nasdroid",
    // Global tech / cloud / social
    "apple", "icloud", "google", "gmail", "youtube", "android", "microsoft", "outlook",
    "office365", "onedrive", "azure", "amazon", "cloudflare", "github", "gitlab", "dropbox",
    "facebook", "instagram", "whatsapp", "telegram", "discord", "netflix", "spotify", "adobe",
    "docusign", "salesforce", "shopify", "paypal", "stripe", "twitter", "linkedin", "reddit",
    "tiktok", "steam", "roblox", "openai", "chatgpt", "anthropic", "claude", "nvidia", "samsung",
    "synology", "qnap", "tailscale", "ngrok",
    // Finance / crypto
    "mastercard", "americanexpress", "chase", "citibank", "wellsfargo", "bankofamerica",
    "barclays", "binance", "coinbase", "metamask", "ledger", "kraken", "bybit", "tether",
    "uniswap", "trustwallet", "phantom",
    // CN / APAC brands & government
    "alipay", "zhifubao", "wechat", "weixin", "tencent", "qqmail", "taobao", "tmall", "alibaba",
    "aliyun", "jingdong", "pinduoduo", "bytedance", "douyin", "baidu", "huawei", "meituan",
    "feishu", "dingtalk", "bilibili", "xiaohongshu", "weibo", "unionpay", "cmbchina", "12306",
    "guoshui", "gongan", "jiaoguan", "shebao", "yibao",
];

/// Tier 3a: High-risk phishing action / financial / agency / brand tokens matched per hyphen segment
/// (raw and both `1->l` / `1->i` leetspeak variants).
const BLOCKED_TOKENS: &[&str] = &[
    "login", "logon", "signin", "signup", "auth", "oauth", "sso", "verify", "verif", "passwd",
    "password", "reset", "recover", "recovery", "unlock", "suspend", "suspended", "billing",
    "invoice", "payment", "pay", "checkout", "wallet", "kyc", "security", "secure", "support",
    "helpdesk", "service", "official", "account", "accounts", "update", "claim", "airdrop",
    "bonus", "reward", "prize", "bank", "banking", "gov", "government", "police", "tax", "irs",
    "hmrc", "icbc", "ccb", "abc", "boc", "cmb", "hsbc", "visa", "amex", "okta", "aws", "okx",
    "nasd", "admin", "root", "system", "abuse", "phish", "scam", "xiaomi",
];

/// Tier 3b: Unmistakable phishing substrings (>= 5 chars) matched directly on hyphen-stripped
/// raw and leetspeak-folded strings.
const PHISHING_SUBSTRINGS: &[&str] = &[
    "login", "signin", "logon", "verify", "passwd", "password", "billing", "invoice", "payment",
    "checkout", "wallet", "security", "helpdesk", "official", "airdrop", "banking", "account",
    "support", "recover", "suspend", "phish",
];

fn fold_leetspeak(s: &str, one_as: char) -> String {
    s.chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => one_as,
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            '8' => 'b',
            '9' => 'g',
            other => other,
        })
        .collect()
}

/// Strict validation for canonical `mesh_<16 lowercase hex chars>` IDs.
pub fn is_valid_mesh_id(mesh_id: &str) -> bool {
    let Some(hex_part) = mesh_id.strip_prefix("mesh_") else {
        return false;
    };
    hex_part.len() == 16 && hex_part.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Convert any mesh identifier (e.g. `mesh_a6ad11cb5a3325d6`, `mesh-a6ad11cb5a3325d6`,
/// or legacy double-prefixed `mesh-mesh_a6ad11cb5a3325d6`) into a canonical, RFC 1035 & TLS-safe
/// DNS label prefixed with `mesh-` and containing only lowercase ASCII alphanumerics and `-`.
pub fn mesh_dns_label(mesh_id: &str) -> String {
    let lowered = mesh_id.trim().to_ascii_lowercase();
    let mut rest = lowered.as_str();
    while let Some(stripped) = rest
        .strip_prefix("mesh_")
        .or_else(|| rest.strip_prefix("mesh-"))
    {
        rest = stripped;
    }
    let sanitized: String = rest
        .chars()
        .map(|c| if c == '_' { '-' } else { c })
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    let core = sanitized.trim_matches('-');
    let mut label = format!("mesh-{core}");
    if label.len() > 63 {
        label.truncate(63);
        while label.ends_with('-') {
            label.pop();
        }
    }
    label
}

/// Strict validation for canonical `dev_<16 lowercase hex chars>` IDs.
pub fn is_valid_device_id(device_id: &str) -> bool {
    let Some(hex_part) = device_id.strip_prefix("dev_") else {
        return false;
    };
    hex_part.len() == 16 && hex_part.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Derive the canonical `mesh_id` from a 32-byte Ed25519 verifying key hex string.
pub fn derive_mesh_id_from_pubkey_hex(pubkey_hex: &str) -> Result<String, ProtoError> {
    let pk_bytes = hex::decode(pubkey_hex.trim())?;
    let pk_arr: [u8; 32] = pk_bytes.try_into().map_err(|_| ProtoError::InvalidKey)?;
    let _ = VerifyingKey::from_bytes(&pk_arr).map_err(|_| ProtoError::InvalidKey)?;
    let hash = blake3::hash(&pk_arr);
    Ok(format!("mesh_{}", hex::encode(&hash.as_bytes()[..8])))
}

/// Derive the canonical `device_id` from a 32-byte Ed25519 verifying key hex string.
pub fn derive_device_id_from_pubkey_hex(pubkey_hex: &str) -> Result<String, ProtoError> {
    let pk_bytes = hex::decode(pubkey_hex.trim())?;
    let pk_arr: [u8; 32] = pk_bytes.try_into().map_err(|_| ProtoError::InvalidKey)?;
    let _ = VerifyingKey::from_bytes(&pk_arr).map_err(|_| ProtoError::InvalidKey)?;
    let hash = blake3::hash(&[b"dev:", &pk_arr[..]].concat());
    Ok(format!("dev_{}", hex::encode(&hash.as_bytes()[..8])))
}

/// Returns true iff `pubkey_hex` cryptographically derives `mesh_id`.
pub fn verify_mesh_pubkey_binding(mesh_id: &str, pubkey_hex: &str) -> bool {
    if !is_valid_mesh_id(mesh_id) {
        return false;
    }
    derive_mesh_id_from_pubkey_hex(pubkey_hex)
        .map(|derived| derived == mesh_id)
        .unwrap_or(false)
}

/// Returns true iff `pubkey_hex` cryptographically derives `device_id`.
pub fn verify_device_pubkey_binding(device_id: &str, pubkey_hex: &str) -> bool {
    if !is_valid_device_id(device_id) {
        return false;
    }
    derive_device_id_from_pubkey_hex(pubkey_hex)
        .map(|derived| derived == device_id)
        .unwrap_or(false)
}

/// Validate a custom Pro vanity subdomain alias (e.g. `xiaoming` for `xiaoming.go.nasdroid.link`).
pub fn validate_custom_alias(raw: &str) -> Result<String, &'static str> {
    let alias = raw.trim().to_ascii_lowercase();
    if alias.len() < 5 || alias.len() > 24 {
        return Err("alias must be 5-24 characters");
    }
    if alias.starts_with('-') || alias.ends_with('-') || alias.contains("--") {
        return Err("alias cannot start/end with '-' or contain '--'");
    }
    if alias.starts_with("mesh-") || alias.starts_with("xn--") {
        return Err("alias uses a reserved prefix");
    }
    if !alias
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    {
        return Err("alias may only contain lowercase letters, digits, and '-'");
    }

    // Tier 1: Exact reserved infrastructure / generic system names (raw + leetspeak)
    let alias_l = fold_leetspeak(&alias, 'l');
    let alias_i = fold_leetspeak(&alias, 'i');
    if EXACT_RESERVED_ALIASES.contains(&alias.as_str())
        || EXACT_RESERVED_ALIASES.contains(&alias_l.as_str())
        || EXACT_RESERVED_ALIASES.contains(&alias_i.as_str())
    {
        return Err("alias is a reserved system name");
    }

    // Tier 2: High-risk brand substrings on hyphen-stripped raw + leetspeak variants
    let compact: String = alias.chars().filter(|&c| c != '-').collect();
    let compact_l = fold_leetspeak(&compact, 'l');
    let compact_i = fold_leetspeak(&compact, 'i');
    if BRAND_SUBSTRINGS.iter().any(|&brand| {
        compact.contains(brand) || compact_l.contains(brand) || compact_i.contains(brand)
    }) {
        return Err("alias contains a reserved brand name");
    }

    // Tier 3a: Per-hyphen token check for phishing action / financial / agency keywords
    for token in alias.split('-') {
        let tok_l = fold_leetspeak(token, 'l');
        let tok_i = fold_leetspeak(token, 'i');
        if BLOCKED_TOKENS.contains(&token)
            || BLOCKED_TOKENS.contains(&tok_l.as_str())
            || BLOCKED_TOKENS.contains(&tok_i.as_str())
        {
            return Err("alias contains a reserved or phishing keyword");
        }
    }

    // Tier 3b: Unmistakable phishing substrings (>= 5 chars) on hyphen-stripped string
    if PHISHING_SUBSTRINGS.iter().any(|&kw| {
        compact.contains(kw) || compact_l.contains(kw) || compact_i.contains(kw)
    }) {
        return Err("alias contains a reserved or phishing keyword");
    }

    Ok(alias)
}

/// Normalize a user-entered voucher/license code (Crockford Base32 typo tolerance).
pub fn normalize_code(raw: &str) -> String {
    raw.trim()
        .to_ascii_uppercase()
        .chars()
        .filter_map(|c| match c {
            ' ' | '_' => None,
            'I' | 'L' => Some('1'),
            'O' => Some('0'),
            'A'..='Z' | '0'..='9' | '-' => Some(c),
            _ => None,
        })
        .collect()
}

fn crockford_check_char(body_without_check: &str) -> char {
    let norm = normalize_code(body_without_check);
    let h = blake3::hash(format!("NAS_CROCKFORD_CHK_V1:{norm}").as_bytes());
    let idx = (h.as_bytes()[0] & 0x1F) as usize;
    CROCKFORD_ALPHABET[idx] as char
}

fn generate_prefixed_code(prefix: &str) -> String {
    let mut rand_bytes = [0u8; 20];
    OsRng.fill_bytes(&mut rand_bytes);
    let mut groups = Vec::with_capacity(4);
    for chunk in rand_bytes.chunks(5) {
        let mut g = String::with_capacity(4);
        // 4 Crockford Base32 chars per group -> 16 * 5 = 80 bits? Use 5 chars per group -> 100 bits!
        for &b in chunk {
            g.push(CROCKFORD_ALPHABET[(b & 0x1F) as usize] as char);
        }
        groups.push(g);
    }
    let clean_prefix: String = prefix
        .trim()
        .to_ascii_uppercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    let body = format!("{clean_prefix}-{}", groups.join("-"));
    let chk = crockford_check_char(&body);
    format!("{body}-{chk}")
}

/// Generate a high-entropy (100-bit) Crockford Base32 one-time traffic voucher code with check char.
/// Example: `NAS-V50G-8K4M2-9P2X7-7Q3W1-4H9NT-C`
pub fn generate_voucher_code(size_tag: &str) -> String {
    let tag: String = size_tag
        .trim()
        .to_ascii_uppercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(6)
        .collect();
    let prefix = if tag.is_empty() {
        "NAS-V".to_string()
    } else {
        format!("NAS-V{tag}")
    };
    generate_prefixed_code(&prefix)
}

/// Generate a high-entropy (100-bit) Crockford Base32 anonymous Pro license key with check char.
/// Example: `NAS-PRO-4H9N2-2R7T6-6B5Y8-8D1KM-F`
pub fn generate_license_key(tier_tag: &str) -> String {
    let tag: String = tier_tag
        .trim()
        .to_ascii_uppercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(6)
        .collect();
    let prefix = if tag.is_empty() {
        "NAS-PRO".to_string()
    } else {
        format!("NAS-{tag}")
    };
    generate_prefixed_code(&prefix)
}

/// Validate the trailing Crockford check character locally before hitting the server database.
pub fn validate_code_checksum(raw: &str) -> bool {
    let norm = normalize_code(raw);
    let Some((body, chk)) = norm.rsplit_once('-') else {
        return false;
    };
    if chk.len() != 1 || body.len() < 12 {
        return false;
    }
    let expected = crockford_check_char(body);
    chk.starts_with(expected)
}

/// Non-secret display hint safe to persist in admin tables (e.g. `NAS-V50G-...-9NT-C`).
pub fn code_display_hint(raw: &str) -> String {
    let norm = normalize_code(raw);
    let parts: Vec<&str> = norm.split('-').collect();
    if parts.len() >= 4 {
        format!("{}-{}-...-{}-{}", parts[0], parts[1], parts[parts.len() - 2], parts[parts.len() - 1])
    } else {
        let head: String = norm.chars().take(6).collect();
        let tail: String = norm.chars().rev().take(4).collect::<String>().chars().rev().collect();
        format!("{head}...{tail}")
    }
}

/// Irreversible salted BLAKE3 hash persisted in the database (plaintext codes are NEVER stored).
pub fn hash_code_with_pepper(pepper: &str, raw_code: &str) -> String {
    let norm = normalize_code(raw_code);
    let input = format!("NASDROID_CODE_V1:{pepper}:{norm}");
    blake3::hash(input.as_bytes()).to_hex().to_string()
}

/// Offline-verifiable Pro entitlement certificate signed by the coordinator's Ed25519 key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EntitlementPayload {
    pub license_hash: String,
    pub device_id: String,
    pub pubkey_hex: String,
    pub mesh_id: String,
    pub tier: String,
    pub features: Vec<String>,
    pub issued_at: i64,
    pub refresh_after: i64,
    pub expires_at: i64,
}

impl EntitlementPayload {
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut feats = self.features.clone();
        feats.sort();
        format!(
            "NASDROID_ENTITLEMENT_V1:{}:{}:{}:{}:{}:{}:{}:{}:{}",
            self.license_hash,
            self.device_id,
            self.pubkey_hex,
            self.mesh_id,
            self.tier,
            feats.join(","),
            self.issued_at,
            self.refresh_after,
            self.expires_at
        )
        .into_bytes()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedEntitlement {
    pub payload: EntitlementPayload,
    pub server_sig_hex: String,
}

impl SignedEntitlement {
    pub fn sign(payload: EntitlementPayload, server_key: &SigningKey) -> Self {
        let sig = server_key.sign(&payload.canonical_signing_bytes());
        Self {
            payload,
            server_sig_hex: hex::encode(sig.to_bytes()),
        }
    }

    pub fn verify(
        &self,
        server_verifying_key: &VerifyingKey,
        expected_device_id: &str,
        expected_pubkey_hex: &str,
        now_unix: i64,
    ) -> Result<(), ProtoError> {
        let sig_bytes = hex::decode(&self.server_sig_hex)?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| ProtoError::BadSignature)?;
        let sig = Signature::from_bytes(&sig_arr);
        server_verifying_key
            .verify(&self.payload.canonical_signing_bytes(), &sig)
            .map_err(|_| ProtoError::BadSignature)?;

        if self.payload.device_id != expected_device_id
            || !self
                .payload
                .pubkey_hex
                .eq_ignore_ascii_case(expected_pubkey_hex)
        {
            return Err(ProtoError::EntitlementDeviceMismatch);
        }
        if now_unix > self.payload.expires_at {
            return Err(ProtoError::EntitlementExpired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_generation_and_roundtrip() {
        let id1 = MeshIdentity::generate();
        let id2 = MeshIdentity::from_secret_hex(&id1.secret_hex()).unwrap();
        assert!(id1.mesh_id.starts_with("mesh_"));
        assert!(id1.device_id.starts_with("dev_"));
        assert_eq!(id1.mesh_id, id2.mesh_id);
        assert_eq!(id1.device_id, id2.device_id);
        assert_eq!(id1.pubkey_hex(), id2.pubkey_hex());
    }

    #[test]
    fn auth_hello_and_frame_roundtrip() {
        let id = MeshIdentity::generate();
        let hello = id.sign_auth_hello(3, 1795658200);
        let bytes = encode_frame(&hello).unwrap();
        let len = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
        assert_eq!(len, bytes.len() - 4);
        let decoded = decode_frame_body(&bytes[4..]).unwrap();
        assert_eq!(decoded, hello);

        if let ControlFrame::AuthHello {
            mesh_id,
            device_id,
            pubkey_hex,
            cluster_epoch,
            timestamp_unix,
            signature_hex,
            protocol_version,
            capabilities,
        } = decoded
        {
            assert_eq!(protocol_version, TUNNEL_PROTOCOL_VERSION);
            assert_eq!(capabilities, default_client_capabilities());
            assert!(verify_auth_hello_signature(
                &mesh_id,
                &device_id,
                &pubkey_hex,
                cluster_epoch,
                timestamp_unix,
                &signature_hex
            )
            .is_ok());
        } else {
            panic!("expected AuthHello");
        }
    }

    #[test]
    fn auth_hello_and_auth_ok_backward_and_forward_compatibility() {
        let id = MeshIdentity::generate();
        let v2_hello = id.sign_auth_hello(7, 1_795_658_900);
        let ControlFrame::AuthHello {
            signature_hex: v2_sig,
            ..
        } = &v2_hello
        else {
            panic!("expected AuthHello");
        };

        // 1. Legacy v1 AuthHello JSON omits `protocol_version` and `capabilities`.
        //    It must deserialize as protocol_version=1, capabilities=[] and keep identical signing bytes.
        let legacy_hello_json = serde_json::json!({
            "type": "auth_hello",
            "mesh_id": id.mesh_id,
            "device_id": id.device_id,
            "pubkey_hex": id.pubkey_hex(),
            "cluster_epoch": 7u64,
            "timestamp_unix": 1_795_658_900u64,
            "signature_hex": v2_sig,
        })
        .to_string();
        let decoded_legacy = decode_frame_body(legacy_hello_json.as_bytes()).unwrap();
        match decoded_legacy {
            ControlFrame::AuthHello {
                mesh_id,
                device_id,
                pubkey_hex,
                cluster_epoch,
                timestamp_unix,
                signature_hex,
                protocol_version,
                capabilities,
            } => {
                assert_eq!(protocol_version, 1);
                assert!(capabilities.is_empty());
                assert!(verify_auth_hello_signature(
                    &mesh_id,
                    &device_id,
                    &pubkey_hex,
                    cluster_epoch,
                    timestamp_unix,
                    &signature_hex,
                )
                .is_ok());
            }
            other => panic!("expected AuthHello, got {other:?}"),
        }

        // 2. sign_auth_hello_with_caps preserves the exact same NASDROID_AUTH_V1 signature
        let custom_hello = id.sign_auth_hello_with_caps(
            7,
            1_795_658_900,
            9,
            vec![
                "webrtc_p2p_v9".to_string(),
                CAP_KEEPALIVE_V1.to_string(),
                CAP_TLS13.to_string(),
                CAP_TLS13.to_string(),
            ],
        );
        match custom_hello {
            ControlFrame::AuthHello {
                signature_hex,
                protocol_version,
                capabilities,
                ..
            } => {
                assert_eq!(&signature_hex, v2_sig);
                assert_eq!(protocol_version, 9);
                let negotiated =
                    negotiate_capabilities(&capabilities, &default_server_capabilities());
                assert_eq!(
                    negotiated,
                    vec![CAP_TLS13.to_string(), CAP_KEEPALIVE_V1.to_string()]
                );
            }
            other => panic!("expected AuthHello, got {other:?}"),
        }

        // 3. Legacy v1 AuthOk JSON omits `server_protocol_version` and `negotiated_capabilities`.
        let legacy_ok_json = serde_json::json!({
            "type": "auth_ok",
            "assigned_session_id": "rsess_1",
            "remaining_bytes": 4096u64,
        })
        .to_string();
        let decoded_ok = decode_frame_body(legacy_ok_json.as_bytes()).unwrap();
        assert_eq!(
            decoded_ok,
            ControlFrame::AuthOk {
                assigned_session_id: "rsess_1".to_string(),
                remaining_bytes: 4096,
                server_protocol_version: 1,
                negotiated_capabilities: Vec::new(),
            }
        );

        // 4. negotiate_capabilities deduplicates duplicates on both sides and preserves server order
        let server_caps = vec![
            CAP_ALIAS_V1.to_string(),
            CAP_TLS13.to_string(),
            CAP_ALIAS_V1.to_string(),
            CAP_MUX_V1.to_string(),
        ];
        let client_caps = vec![
            "future_cap_v99".to_string(),
            CAP_MUX_V1.to_string(),
            CAP_ALIAS_V1.to_string(),
            CAP_MUX_V1.to_string(),
        ];
        assert_eq!(
            negotiate_capabilities(&client_caps, &server_caps),
            vec![CAP_ALIAS_V1.to_string(), CAP_MUX_V1.to_string()]
        );
    }

    #[test]
    fn mesh_and_device_pubkey_binding_checks() {
        let id = MeshIdentity::generate();
        let other = MeshIdentity::generate();
        assert!(is_valid_mesh_id(&id.mesh_id));
        assert!(is_valid_device_id(&id.device_id));
        assert!(verify_mesh_pubkey_binding(&id.mesh_id, &id.pubkey_hex()));
        assert!(verify_device_pubkey_binding(&id.device_id, &id.pubkey_hex()));
        assert!(!verify_mesh_pubkey_binding(&id.mesh_id, &other.pubkey_hex()));
        assert!(!is_valid_mesh_id("mesh_../../etc"));
        assert!(!is_valid_mesh_id("mesh_ZZZZZZZZZZZZZZZZ"));
    }

    #[test]
    fn custom_alias_validation_and_reserved_blocklist() {
        // Valid 5..=24 char aliases (including legitimate personal names & compound words)
        assert_eq!(validate_custom_alias("XiaoMing").unwrap(), "xiaoming");
        assert_eq!(validate_custom_alias("abcde").unwrap(), "abcde");
        assert_eq!(validate_custom_alias("my-nas-01").unwrap(), "my-nas-01");
        assert_eq!(validate_custom_alias("my-cloud").unwrap(), "my-cloud");
        assert_eq!(validate_custom_alias("alice-photos").unwrap(), "alice-photos");
        assert_eq!(validate_custom_alias("lin-backup").unwrap(), "lin-backup");
        assert_eq!(
            validate_custom_alias("a".repeat(24).as_str()).unwrap(),
            "a".repeat(24)
        );

        // Length & syntax violations
        assert!(validate_custom_alias("ab").is_err());
        assert!(validate_custom_alias("abcd").is_err());
        assert!(validate_custom_alias(&"a".repeat(25)).is_err());
        assert!(validate_custom_alias("-badname").is_err());
        assert!(validate_custom_alias("badname-").is_err());
        assert!(validate_custom_alias("bad--name").is_err());
        assert!(validate_custom_alias("mesh-1234").is_err());
        assert!(validate_custom_alias("xn--punycode").is_err());
        assert!(validate_custom_alias("bad_name").is_err());

        // Tier 1: Exact reserved words (raw & leetspeak)
        for reserved in [
            "admin", "coord", "relay", "status", "portal", "cloud", "backup", "photos",
            "files", "c1oud", "st0re", "nasdroid",
        ] {
            assert!(
                validate_custom_alias(reserved).is_err(),
                "expected reserved alias `{reserved}` to be rejected"
            );
        }

        // Tier 2: High-risk brands (raw, hyphenated, and leetspeak 1->l / 1->i)
        for brand in [
            "paypal", "paypa1", "app1e", "1cloud", "g00gle", "a1ipay", "m1crosoft",
            "my-wechat", "my-nasdroid", "apple-home", "ic1oud-drive", "go-12306",
            "my-office365", "b1nance", "metamask-vault", "ta0ba0", "huawe1",
        ] {
            assert!(
                validate_custom_alias(brand).is_err(),
                "expected brand alias `{brand}` to be rejected"
            );
        }

        // Tier 3a & 3b: Phishing tokens, agency/bank tokens, xiaomi token, and phishing substrings
        for phish in [
            "apple-login", "icbc-bank", "my-verify", "user-passwd", "fast-pay",
            "free-airdrop", "mylogin", "safe-wallet", "acct-recover", "my-support",
            "xiaomi", "xiaomi-nas", "my-xiaomi", "x1aom1", "gov-portal", "tax-refund",
            "okx-trade", "aws-home", "adm1n-nas",
        ] {
            assert!(
                validate_custom_alias(phish).is_err(),
                "expected phishing/token alias `{phish}` to be rejected"
            );
        }
    }

    #[test]
    fn crockford_voucher_license_checksum_and_pepper_hash() {
        let v = generate_voucher_code("50G");
        assert!(v.starts_with("NAS-V50G-"));
        assert!(validate_code_checksum(&v));
        assert!(validate_code_checksum(&v.to_lowercase()));
        // Typo tolerance: O -> 0, l -> 1
        let with_spaces = format!("  {}  ", v.replace('-', " - "));
        assert_eq!(
            hash_code_with_pepper("pepper1", &v),
            hash_code_with_pepper("pepper1", &with_spaces)
        );
        assert_ne!(
            hash_code_with_pepper("pepper1", &v),
            hash_code_with_pepper("pepper2", &v)
        );

        // Tamper last char -> checksum fails
        let mut tampered = v.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == '0' { '1' } else { '0' });
        assert!(!validate_code_checksum(&tampered));

        let lic = generate_license_key("PRO");
        assert!(lic.starts_with("NAS-PRO-"));
        assert!(validate_code_checksum(&lic));
        let hint = code_display_hint(&lic);
        assert!(hint.contains("..."));
        assert!(hint.len() < lic.len());
    }

    #[test]
    fn offline_signed_entitlement_verify_and_tamper_checks() {
        let server_sk = SigningKey::generate(&mut OsRng);
        let server_vk = server_sk.verifying_key();
        let dev = MeshIdentity::generate();
        let other = MeshIdentity::generate();

        let payload = EntitlementPayload {
            license_hash: "abc123".to_string(),
            device_id: dev.device_id.clone(),
            pubkey_hex: dev.pubkey_hex(),
            mesh_id: dev.mesh_id.clone(),
            tier: "pro_lifetime".to_string(),
            features: vec!["custom_alias".into(), "mesh_multi".into()],
            issued_at: 1_760_000_000,
            refresh_after: 1_760_604_800,
            expires_at: 1_762_592_000,
        };
        let cert = SignedEntitlement::sign(payload, &server_sk);
        assert!(cert
            .verify(&server_vk, &dev.device_id, &dev.pubkey_hex(), 1_760_100_000)
            .is_ok());

        // Expired
        assert!(matches!(
            cert.verify(&server_vk, &dev.device_id, &dev.pubkey_hex(), 1_763_000_000),
            Err(ProtoError::EntitlementExpired)
        ));

        // Different device
        assert!(matches!(
            cert.verify(&server_vk, &other.device_id, &other.pubkey_hex(), 1_760_100_000),
            Err(ProtoError::EntitlementDeviceMismatch)
        ));

        // Tampered tier
        let mut tampered = cert.clone();
        tampered.payload.tier = "enterprise".to_string();
        assert!(matches!(
            tampered.verify(&server_vk, &dev.device_id, &dev.pubkey_hex(), 1_760_100_000),
            Err(ProtoError::BadSignature)
        ));
    }

    #[test]
    fn mesh_dns_label_normalizes_and_avoids_double_prefix_or_underscores() {
        assert_eq!(mesh_dns_label("mesh_a6ad11cb5a3325d6"), "mesh-a6ad11cb5a3325d6");
        assert_eq!(mesh_dns_label("mesh-a6ad11cb5a3325d6"), "mesh-a6ad11cb5a3325d6");
        assert_eq!(
            mesh_dns_label("mesh-mesh_a6ad11cb5a3325d6"),
            "mesh-a6ad11cb5a3325d6"
        );
        assert_eq!(mesh_dns_label("  MESH_A6AD_11CB  "), "mesh-a6ad-11cb");
        assert_eq!(mesh_dns_label("a6ad11cb5a3325d6"), "mesh-a6ad11cb5a3325d6");
        assert!(!mesh_dns_label("mesh_a6ad11cb5a3325d6").contains('_'));
    }

    #[test]
    fn stream_multiplex_control_frames_roundtrip() {
        let frames = [
            ControlFrame::StreamOpen {
                stream_id: 42,
                host: "mesh-a6ad11cb5a3325d6.go.nasdroid.link".to_string(),
                is_official_relay: true,
            },
            ControlFrame::StreamData {
                stream_id: 42,
                payload_b64: "R0VUIC8gSFRUUC8xLjENCg0K".to_string(),
            },
            ControlFrame::StreamClose { stream_id: 42 },
        ];
        for f in frames {
            let enc = encode_frame(&f).unwrap();
            let dec = decode_frame_body(&enc[4..]).unwrap();
            assert_eq!(dec, f);
        }
    }

    #[test]
    fn binary_wire_frame_roundtrip_and_json_disjointness() {
        // Binary payload starting with '{' must still decode cleanly as StreamDataBin (marker 0x01)
        let raw_payload = b"{\"hello\":true}\x00\xffbinary-data".to_vec();
        let bin = WireFrame::StreamDataBin {
            stream_id: 0x0102_0304,
            payload: raw_payload.clone(),
        };
        let enc = encode_wire_frame(&bin).unwrap();
        assert_eq!(enc[4], BIN_FRAME_STREAM_DATA);
        assert_eq!(enc.len(), 4 + 1 + 4 + raw_payload.len());
        let dec = decode_wire_frame_body(&enc[4..]).unwrap();
        assert_eq!(dec, bin);

        // JSON ControlFrame starts with '{' and decodes as WireFrame::Control
        let ctrl = WireFrame::Control(ControlFrame::Ping { nonce: 77 });
        let enc_ctrl = encode_wire_frame(&ctrl).unwrap();
        assert_eq!(enc_ctrl[4], b'{');
        assert_eq!(decode_wire_frame_body(&enc_ctrl[4..]).unwrap(), ctrl);
    }
}
