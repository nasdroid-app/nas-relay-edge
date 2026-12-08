use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::{find_header_end, find_lf_header_end, strip_host_port};

pub(crate) const DEFAULT_OFFICIAL_PORTAL_URL: &str = "https://nasdroid.com";

/// Bespoke "NΛS" architectural bold geometric glyph paths (crossbar-free Λ chevron + optical kerning).
/// Kept byte-for-byte identical to `NasBrandWordmark.kt` and `SidebarRail.tsx`.
const WORDMARK_PRIMARY_PATH: &str = concat!(
    "M0 15.18V1.38H2.12L9.6 11.32L8.48 11.57V1.38H11.21V15.18H9.08L1.72 5.15L2.74 4.9V15.18Z ",
    "M12.23 15.18L16.98 1.32H19.88L24.64 15.18H22.2L18.43 4.54L14.67 15.18Z ",
    "M30.53 15.4Q29.23 15.4 28.1 14.92Q26.97 14.45 26.15 13.58Q25.33 12.71 24.94 11.54",
    "L27.19 10.54Q27.7 11.7 28.63 12.36Q29.56 13.01 30.7 13.01Q31.32 13.01 31.77 12.82",
    "Q32.22 12.62 32.48 12.28Q32.73 11.94 32.73 11.47Q32.73 10.93 32.41 10.57",
    "Q32.08 10.2 31.41 9.99L28.73 9.12Q27.1 8.59 26.27 7.6Q25.44 6.61 25.44 5.23",
    "Q25.44 4.02 26.04 3.1Q26.63 2.18 27.7 1.67Q28.77 1.15 30.16 1.15Q31.4 1.15 32.45 1.58",
    "Q33.5 2.01 34.26 2.79Q35.02 3.56 35.4 4.63L33.17 5.64Q32.77 4.65 31.98 4.09",
    "Q31.19 3.54 30.16 3.54Q29.56 3.54 29.1 3.73Q28.64 3.93 28.39 4.29Q28.14 4.65 28.14 5.12",
    "Q28.14 5.64 28.48 6.03Q28.82 6.42 29.49 6.64L32.1 7.47Q33.76 8 34.59 8.96",
    "Q35.41 9.92 35.41 11.3Q35.41 12.5 34.79 13.43Q34.16 14.35 33.07 14.87Q31.98 15.4 30.53 15.4Z",
);

/// Editorial italic serif "Droid" glyph paths (optically kerned to pair with architectural NΛS).
/// Kept byte-for-byte identical to `NasBrandWordmark.kt` and `SidebarRail.tsx`.
const WORDMARK_SECONDARY_PATH: &str = concat!(
    "M42 14.25Q43.48 14.25 44.73 13.89Q45.99 13.53 46.97 12.84Q47.96 12.15 48.64 11.16",
    "Q49.32 10.18 49.69 8.94Q50.05 7.69 50.05 6.22Q50.05 4.77 49.5 3.77Q48.95 2.78 47.82 2.26",
    "Q46.69 1.75 44.94 1.75H42.5L42.77 0.82H45.48Q47.7 0.82 49.15 1.45Q50.6 2.08 51.32 3.31",
    "Q52.03 4.54 52.03 6.34Q52.03 8.18 51.37 9.78Q50.71 11.38 49.43 12.59Q48.15 13.8 46.28 14.49",
    "Q44.4 15.18 41.97 15.18H38.37L38.7 14.25ZM41.76 1.69L40.27 1.21L40.39 0.82H43.86",
    "L39.5 15.18H36.09L36.21 14.79L37.94 14.28Z ",
    "M55.31 7.15Q55.28 7.13 55.24 7.11Q55.21 7.09 55.15 7.09Q54.78 7.09 54.42 7.25",
    "Q54.06 7.41 53.68 7.82Q53.3 8.23 52.88 9L52.51 8.85Q52.98 7.63 53.52 6.94",
    "Q54.06 6.26 54.65 5.97Q55.25 5.69 55.87 5.69Q56.09 5.69 56.3 5.71Q56.51 5.74 56.71 5.78",
    "Q56.92 5.83 57.13 5.9L55.95 9.74L55.89 9.72Q56.61 8.28 57.26 7.39Q57.91 6.5 58.54 6.09",
    "Q59.18 5.68 59.81 5.68Q60.44 5.68 60.74 5.99Q61.03 6.29 61.03 6.77Q61.03 7.14 60.85 7.43",
    "Q60.67 7.72 60.38 7.88Q60.08 8.05 59.73 8.05Q59.6 8.05 59.5 7.95Q59.39 7.86 59.27 7.63",
    "Q59.15 7.4 59.02 7.29Q58.9 7.18 58.73 7.18Q58.46 7.18 58.12 7.43Q57.78 7.68 57.41 8.13",
    "Q57.04 8.59 56.68 9.22Q56.31 9.86 55.97 10.63Q55.63 11.4 55.36 12.28L54.46 15.18H52.85Z ",
    "M65.6 5.68Q66.49 5.68 67.12 6.05Q67.75 6.43 68.09 7.13Q68.43 7.84 68.43 8.84",
    "Q68.43 10.11 68.03 11.29Q67.63 12.46 66.92 13.39Q66.22 14.31 65.28 14.85",
    "Q64.34 15.4 63.26 15.4Q62.38 15.4 61.74 15.02Q61.11 14.65 60.77 13.94",
    "Q60.43 13.23 60.43 12.23Q60.43 10.96 60.83 9.79Q61.23 8.61 61.93 7.69",
    "Q62.64 6.76 63.57 6.22Q64.51 5.68 65.6 5.68ZM63.27 14.69Q63.81 14.69 64.32 14.31",
    "Q64.84 13.93 65.28 13.27Q65.72 12.61 66.06 11.78Q66.4 10.95 66.59 10.05",
    "Q66.78 9.14 66.78 8.27Q66.78 7.3 66.49 6.84Q66.21 6.38 65.58 6.38Q65.04 6.38 64.53 6.76",
    "Q64.02 7.15 63.57 7.8Q63.13 8.46 62.79 9.29Q62.46 10.12 62.27 11.03Q62.08 11.93 62.08 12.8",
    "Q62.08 13.77 62.36 14.23Q62.65 14.69 63.27 14.69Z ",
    "M69.54 14.68L72.36 6.86L72.68 7.14Q72.33 7.12 71.88 7.3Q71.43 7.48 70.94 7.83",
    "Q70.45 8.19 69.96 8.73L69.65 8.44Q70.41 7.36 71.05 6.76Q71.7 6.16 72.27 5.92",
    "Q72.83 5.68 73.35 5.68Q73.82 5.68 74.02 5.87Q74.23 6.05 74.11 6.4L71.28 14.4",
    "L71.06 13.97Q71.41 14.02 71.86 13.88Q72.32 13.74 72.83 13.42Q73.35 13.1 73.89 12.59",
    "L74.18 12.91Q73.41 13.84 72.75 14.38Q72.09 14.93 71.53 15.16Q70.97 15.4 70.46 15.4",
    "Q69.84 15.4 69.62 15.22Q69.4 15.04 69.54 14.68ZM73.18 1.34Q73.18 0.99 73.34 0.7",
    "Q73.5 0.42 73.79 0.25Q74.08 0.08 74.46 0.08Q75.03 0.08 75.38 0.44Q75.73 0.81 75.73 1.34",
    "Q75.73 1.7 75.57 1.99Q75.41 2.28 75.12 2.45Q74.84 2.62 74.45 2.62Q73.88 2.62 73.53 2.25",
    "Q73.18 1.88 73.18 1.34Z ",
    "M82.29 7.32Q82.18 7 81.88 6.77Q81.58 6.55 81.11 6.55Q80.34 6.55 79.65 7.04",
    "Q78.97 7.52 78.39 8.3Q77.81 9.09 77.38 9.98Q76.96 10.87 76.72 11.69Q76.49 12.51 76.49 13.07",
    "Q76.49 13.55 76.73 13.78Q76.98 14.01 77.38 14.01Q77.67 14.01 78.08 13.81",
    "Q78.5 13.62 78.95 13.26Q79.41 12.9 79.86 12.4Q80.31 11.9 80.69 11.29Q81.08 10.68 81.32 9.99",
    "L83.9 1.73Q83.71 1.55 83.52 1.39Q83.33 1.24 83.1 1.1Q82.87 0.96 82.57 0.84L82.65 0.57",
    "L85.79 0H86.02L81.53 14.4L81.31 13.97Q81.66 14.02 82.12 13.88Q82.58 13.73 83.1 13.4",
    "Q83.61 13.07 84.14 12.57L84.42 12.89Q83.25 14.26 82.36 14.83Q81.48 15.4 80.73 15.4",
    "Q80.22 15.4 80.01 15.19Q79.79 14.98 79.92 14.61L81.04 11.15L81.3 11.15",
    "Q80.46 12.4 79.79 13.23Q79.12 14.05 78.57 14.51Q78.02 14.98 77.55 15.17",
    "Q77.08 15.37 76.66 15.37Q76.08 15.37 75.64 15.15Q75.21 14.93 74.97 14.46",
    "Q74.73 13.99 74.73 13.24Q74.73 12.4 75.05 11.39Q75.37 10.38 75.94 9.39",
    "Q76.52 8.39 77.29 7.56Q78.06 6.73 78.95 6.23Q79.85 5.73 80.83 5.73",
    "Q81.46 5.73 81.9 5.98Q82.34 6.23 82.69 6.74Z",
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RelayStatusPageKind {
    Offline,
    QuotaExceeded,
    Unavailable,
}

impl RelayStatusPageKind {
    pub(crate) fn status_line(self) -> (u16, &'static str) {
        match self {
            Self::Offline => (502, "Bad Gateway"),
            Self::QuotaExceeded => (429, "Too Many Requests"),
            Self::Unavailable => (403, "Forbidden"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IngressRequestMeta {
    pub(crate) is_head: bool,
    pub(crate) wants_html: bool,
    pub(crate) prefer_zh: bool,
    pub(crate) is_visitor_link: bool,
}

/// Inspects an HTTP/1.1 request head to determine whether the caller is a browser
/// performing a top-level document navigation (`GET`/`HEAD` accepting `text/html` on a
/// non-API/non-protocol path), whether Chinese (`zh`) is preferred via `Accept-Language`,
/// and whether the request targets a guest share/drop link (`/share/*` or `/drop/*`).
pub(crate) fn parse_ingress_request_meta(raw_head: &[u8]) -> IngressRequestMeta {
    let head_len = find_header_end(raw_head)
        .or_else(|| find_lf_header_end(raw_head))
        .unwrap_or(raw_head.len());
    let Ok(head) = std::str::from_utf8(&raw_head[..head_len]) else {
        return IngressRequestMeta {
            is_head: false,
            wants_html: false,
            prefer_zh: false,
            is_visitor_link: false,
        };
    };

    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("").trim_end_matches('\r');
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");
    let is_head = method.eq_ignore_ascii_case("HEAD");
    let is_get_or_head = is_head || method.eq_ignore_ascii_case("GET");
    let path = target.split('?').next().unwrap_or("/");

    let mut accepts_html = false;
    let mut has_other_dest = false;
    let mut saw_empty_dest = false;
    let mut has_navigate_mode = false;
    let mut has_non_navigate_mode = false;
    let mut accept_lang = "";

    for line in lines {
        let trimmed = line.trim_end_matches('\r');
        let Some((name, val)) = trimmed.split_once(':') else {
            continue;
        };
        let key = name.trim();
        let val = val.trim();
        if key.eq_ignore_ascii_case("accept") {
            if accept_header_allows_html(val) {
                accepts_html = true;
            }
        } else if key.eq_ignore_ascii_case("accept-language") && accept_lang.is_empty() {
            accept_lang = val;
        } else if key.eq_ignore_ascii_case("sec-fetch-dest") {
            let dest = val.to_ascii_lowercase();
            if dest == "empty" {
                saw_empty_dest = true;
            } else if !dest.is_empty() && dest != "document" {
                has_other_dest = true;
            }
        } else if key.eq_ignore_ascii_case("sec-fetch-mode") {
            let mode = val.to_ascii_lowercase();
            if mode == "navigate" {
                has_navigate_mode = true;
            } else if !mode.is_empty() {
                has_non_navigate_mode = true;
            }
        }
    }

    // Chromium/WebKit Service Workers forwarding top-level navigations via `fetch(event.request)`
    // preserve `Sec-Fetch-Mode: navigate` and `Accept: text/html,...` while resetting
    // `Sec-Fetch-Dest` to `empty`. Programmatic JS `fetch()` / XHR calls cannot set
    // `Sec-Fetch-Mode: navigate`, so allowing `empty` strictly under `navigate` mode keeps
    // subresource/API fetches on `text/plain` while preserving the HTML status page on reload.
    let is_sw_forwarded_navigate = saw_empty_dest && has_navigate_mode && !has_non_navigate_mode;
    let subresource_dest = has_other_dest || (saw_empty_dest && !is_sw_forwarded_navigate);

    let wants_html = is_get_or_head
        && accepts_html
        && !subresource_dest
        && !is_non_document_protocol_path(path);

    IngressRequestMeta {
        is_head,
        wants_html,
        prefer_zh: accept_language_prefers_zh(accept_lang),
        is_visitor_link: is_visitor_share_or_drop_path(path),
    }
}

fn is_visitor_share_or_drop_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower == "/share"
        || lower.starts_with("/share/")
        || lower == "/drop"
        || lower.starts_with("/drop/")
}

fn accept_header_allows_html(accept: &str) -> bool {
    for item in accept.split(',') {
        let mut segs = item.split(';');
        let media = segs.next().unwrap_or("").trim();
        if !media.eq_ignore_ascii_case("text/html")
            && !media.eq_ignore_ascii_case("application/xhtml+xml")
        {
            continue;
        }
        let mut q_zero = false;
        for param in segs {
            if let Some((k, v)) = param.split_once('=') {
                if k.trim().eq_ignore_ascii_case("q") {
                    if let Ok(q) = v.trim().parse::<f32>() {
                        if q <= 0.0 {
                            q_zero = true;
                        }
                    }
                }
            }
        }
        if !q_zero {
            return true;
        }
    }
    false
}

fn is_non_document_protocol_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower == "/favicon.ico"
        || lower == "/robots.txt"
        || lower == "/sw.js"
        || lower == "/manifest.webmanifest"
        || lower == "/api"
        || lower.starts_with("/api/")
        || lower == "/dav"
        || lower.starts_with("/dav/")
        || lower == "/s3"
        || lower.starts_with("/s3/")
        || lower == "/rest"
        || lower.starts_with("/rest/")
        || lower == "/opds"
        || lower.starts_with("/opds/")
        || lower == "/mcp"
        || lower.starts_with("/mcp/")
        || lower == "/oauth"
        || lower.starts_with("/oauth/")
        || lower == "/dlna"
        || lower.starts_with("/dlna/")
        || lower.starts_with("/.well-known/")
        || lower.starts_with("/assets/")
}

fn accept_language_prefers_zh(header: &str) -> bool {
    let mut best_zh: f32 = -1.0;
    let mut best_other: f32 = -1.0;
    for item in header.split(',') {
        let mut segs = item.split(';');
        let tag = segs.next().unwrap_or("").trim().to_ascii_lowercase();
        if tag.is_empty() || tag == "*" {
            continue;
        }
        let mut q = 1.0_f32;
        for param in segs {
            if let Some((k, v)) = param.split_once('=') {
                if k.trim().eq_ignore_ascii_case("q") {
                    if let Ok(parsed) = v.trim().parse::<f32>() {
                        q = parsed.clamp(0.0, 1.0);
                    }
                }
            }
        }
        if q <= 0.0 {
            continue;
        }
        if tag == "zh" || tag.starts_with("zh-") || tag.starts_with("zh_") {
            if q > best_zh {
                best_zh = q;
            }
        } else if q > best_other {
            best_other = q;
        }
    }
    best_zh > 0.0 && best_zh >= best_other
}

/// Strictly validates a hostname for safe display inside the status page.
/// Rejects any non-DNS characters so attacker-crafted `Host` headers can never inject markup.
pub(crate) fn sanitize_display_host(raw_host: &str) -> Option<String> {
    let host = strip_host_port(raw_host);
    if host.is_empty() || host.len() > 128 || host.starts_with('.') || host.ends_with('.') {
        return None;
    }
    if host
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_'))
    {
        Some(host)
    } else {
        None
    }
}

/// Splits a validated hostname into `(device_label, suffix)` for subtle two-tone typography
/// (highlighting the device subdomain while dimming `.go.nasdroid.link` or the base domain).
fn format_host_inner_html(clean_host: &str) -> String {
    if let Some((head, rest)) = clean_host.split_once('.') {
        if rest.contains('.') && head != "go" {
            return format!(
                r#"<span class="host-id">{head}</span><span class="host-dom">.{rest}</span>"#
            );
        }
    }
    format!(r#"<span class="host-id">{clean_host}</span>"#)
}

/// Validates an external portal URL (`http://` or `https://`, ASCII printable without quotes/whitespace).
pub(crate) fn sanitize_portal_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("https://") && !lower.starts_with("http://") {
        return None;
    }
    if trimmed.bytes().any(|b| {
        !b.is_ascii()
            || b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(b, b'"' | b'\'' | b'<' | b'>')
    }) {
        return None;
    }
    Some(trimmed.to_string())
}

fn portal_display_label(url: &str) -> &str {
    let without_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    without_scheme.trim_end_matches('/')
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders a restrained, zero-JS, zero-external-asset HTML status page matching
/// the NASDroid v5 CRAFT design system (Alabaster Porcelain light & Satin Obsidian dark),
/// with pure-CSS `中 / EN` switching, hardware standby LED breathing, owner vs visitor
/// link copy, and two-tone hostname typography.
pub(crate) fn render_relay_status_html(
    kind: RelayStatusPageKind,
    raw_host: &str,
    portal_url: Option<&str>,
    prefer_zh: bool,
    is_visitor_link: bool,
) -> String {
    let (status_code, _) = kind.status_line();
    let lang = if prefer_zh { "zh-CN" } else { "en" };
    let zh_checked = if prefer_zh { " checked" } else { "" };
    let en_checked = if prefer_zh { "" } else { " checked" };

    let (
        title_zh,
        title_en,
        h1_zh,
        h1_en,
        desc_zh,
        desc_en,
        show_retry,
    ) = match (kind, is_visitor_link) {
        (RelayStatusPageKind::Offline, false) => (
            "设备当前离线 · NASDroid",
            "Device Offline · NASDroid",
            "设备当前未在线",
            "Device is offline",
            "暂未检测到这台手机的远程通道。请确认设备已联网，并在 NASDroid 中开启了外网远程访问。",
            "No active tunnel from this device right now. Make sure the phone is online with Remote Access turned on in NASDroid.",
            true,
        ),
        (RelayStatusPageKind::Offline, true) => (
            "分享设备当前离线 · NASDroid",
            "Shared Device Offline · NASDroid",
            "分享设备当前离线",
            "Shared device is offline",
            "提供此链接的手机当前未在线，暂时无法打开。请稍后重试，或联系分享者保持设备在线。",
            "The phone hosting this link isn't online right now. Try again shortly, or ask the sender to bring their device online.",
            true,
        ),
        (RelayStatusPageKind::QuotaExceeded, false) => (
            "官方中继配额已用尽 · NASDroid",
            "Official Relay Quota Exhausted · NASDroid",
            "官方中继配额已用尽",
            "Official relay quota exhausted",
            "该设备的官方中继流量配额已耗尽（官方中继按上行+下行双向计费）。WebRTC P2P 直连信令仍保持可用；你可以在手机端 NASDroid 购买流量包、升级 Pro 订阅，或切换至自建中继 / 局域网直连。",
            "This device's official relay allowance is exhausted (metered bidirectionally for upload + download). WebRTC P2P signaling remains available; top up or upgrade to Pro in NASDroid on the phone, or switch to a self-hosted relay or local LAN.",
            true,
        ),
        (RelayStatusPageKind::QuotaExceeded, true) => (
            "中继配额已用尽 · NASDroid",
            "Relay Quota Reached · NASDroid",
            "分享设备中继配额已满",
            "Relay quota reached",
            "提供此链接的设备本月官方中继流量已达上限，暂时无法访问。请稍后重试或联系分享者。",
            "The device hosting this link has reached its monthly official relay allowance. Please try again later or contact the sender.",
            true,
        ),
        (RelayStatusPageKind::Unavailable, _) => (
            "访问暂不可用 · NASDroid",
            "Access Unavailable · NASDroid",
            "此地址当前不可访问",
            "This address is unavailable",
            "该远程地址的中继服务已暂停。如你是设备持有者，请检查 NASDroid 中的远程访问设置。",
            "Relay access for this address is currently suspended. If you own this device, check Remote Access settings in NASDroid.",
            false,
        ),
    };

    let page_title = if prefer_zh { title_zh } else { title_en };
    let blurb_zh = "将闲置 Android 手机变为独立个人私有云——文件保存在本机，支持网页管理、WebDAV、SMB、OpenSubsonic 与 P2P 直连。";
    let blurb_en = "Turns an Android phone into a self-contained personal NAS — files stay on-device with Web Console, WebDAV, SMB, OpenSubsonic, and direct P2P.";

    let host_block = sanitize_display_host(raw_host)
        .map(|h| {
            let inner = format_host_inner_html(&h);
            format!(r#"<div class="host" aria-label="Address">{inner}</div>"#)
        })
        .unwrap_or_default();

    let action_block = if show_retry {
        r#"<div class="actions"><a class="btn" href=""><span class="i-zh">重新连接</span><span class="i-en">Try again</span></a></div>"#
    } else {
        ""
    };

    let portal_link = portal_url
        .and_then(sanitize_portal_url)
        .map(|url| {
            let escaped_url = escape_html(&url);
            let label = escape_html(portal_display_label(&url));
            format!(
                r#"<a class="ext" href="{escaped_url}" target="_blank" rel="noopener noreferrer">{label} <span aria-hidden="true">&#8599;</span></a>"#
            )
        })
        .unwrap_or_default();

    let (led_color, led_cls, favicon_led) = match kind {
        RelayStatusPageKind::Offline => ("var(--m-led-idle)", r#" class="led-idle""#, "%23F5A524"),
        RelayStatusPageKind::QuotaExceeded => ("var(--m-latch)", "", "%23FF6422"),
        RelayStatusPageKind::Unavailable => ("var(--muted)", "", "%236C7485"),
    };

    let favicon_href = format!(
        "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64' fill='none'%3E\
         %3Crect x='2' y='2' width='60' height='60' rx='16' fill='%23171C26' stroke='%232D3546' stroke-width='2'/%3E\
         %3Ccircle cx='11.5' cy='11.5' r='3' fill='{favicon_led}'/%3E\
         %3Crect x='13' y='16' width='38' height='36' rx='7' fill='%230B0E14'/%3E\
         %3Crect x='16.5' y='19.5' width='14' height='29' rx='3.2' fill='%23252D3D'/%3E\
         %3Crect x='33.5' y='19.5' width='14' height='29' rx='3.2' fill='%23252D3D'/%3E\
         %3Crect x='36.5' y='21.5' width='8' height='5.5' rx='1.6' fill='%23FF6422'/%3E\
         %3Cpath d='M20 40.5h7M20 44h7M37 40.5h7M37 44h7' stroke='%23455068' stroke-width='1.8' stroke-linecap='round'/%3E\
         %3C/svg%3E"
    );

    format!(
        r##"<!doctype html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<meta name="color-scheme" content="light dark">
<link rel="icon" href="{favicon_href}">
<title>{page_title}</title>
<style>
:root{{color-scheme:light dark;--bg:#F3F2EE;--card:#FFFFFF;--tray:#EAE8E3;--foot:#F6F5F3;--ring:rgba(15,23,42,.06);--div:rgba(15,23,42,.065);--shadow:0 2px 10px rgba(15,23,42,.04),0 1px 2px rgba(15,23,42,.025);--ink:#18191C;--sec:#52555E;--muted:#84868E;--wm-sec:.68;--m-chassis:#FFFFFF;--m-stroke:#DDDAD2;--m-well:#1C212B;--m-tray:#F9F8F5;--m-latch:#E0511B;--m-vent:#CBC7BE;--m-led-idle:#D97706;--m-shadow:drop-shadow(0 1px 2px rgba(15,23,42,.10));--btn-bg:#18191C;--btn-fg:#FFFFFF;--btn-hv:#2B2D33;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;--sans:-apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI","PingFang SC","Noto Sans SC",sans-serif}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0B0D12;--card:#151922;--tray:#11151E;--foot:#131720;--ring:rgba(255,255,255,.06);--div:rgba(255,255,255,.06);--shadow:0 10px 30px rgba(0,0,0,.38);--ink:#F2F0EC;--sec:#A4ABB8;--muted:#6C7485;--wm-sec:.74;--m-chassis:#171C26;--m-stroke:#2D3546;--m-well:#0B0E14;--m-tray:#252D3D;--m-latch:#FF6422;--m-vent:#455068;--m-led-idle:#F5A524;--m-shadow:drop-shadow(0 2px 5px rgba(0,0,0,.34));--btn-bg:#F2F0EC;--btn-fg:#0B0D12;--btn-hv:#FFFFFF}}}}
*{{box-sizing:border-box}}
html,body{{height:100%;margin:0}}
body{{background:var(--bg);color:var(--ink);font-family:var(--sans);-webkit-font-smoothing:antialiased;display:grid;place-items:center;padding:24px}}
.lt{{position:absolute;opacity:0;pointer-events:none;width:1px;height:1px}}
.i-zh,.i-en{{display:none}}
#l-zh:checked ~ .wrap .i-zh{{display:inline}}
#l-en:checked ~ .wrap .i-en{{display:inline}}
#l-zh:checked ~ .wrap label[for="l-zh"],#l-en:checked ~ .wrap label[for="l-en"]{{color:var(--ink);font-weight:600}}
#l-zh:focus-visible ~ .wrap label[for="l-zh"],#l-en:focus-visible ~ .wrap label[for="l-en"],.btn:focus-visible,.ext:focus-visible{{outline:2px solid var(--m-latch);outline-offset:2px}}
.wrap{{width:100%;max-width:440px}}
.card{{background:var(--card);border-radius:18px;box-shadow:0 0 0 1px var(--ring),var(--shadow);overflow:hidden}}
.main{{padding:26px 26px 24px}}
.top{{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:24px}}
.brand{{display:inline-flex;align-items:center;gap:10px;color:var(--ink)}}
.mark{{width:30px;height:30px;flex-shrink:0;display:block;filter:var(--m-shadow)}}
.wm{{display:block;height:17px;width:auto;flex-shrink:0;color:var(--ink);overflow:visible}}
.wm-sec{{opacity:var(--wm-sec)}}
.led-idle{{animation:breathe 4.2s ease-in-out infinite}}
@keyframes breathe{{0%,100%{{opacity:1}}50%{{opacity:.28}}}}
@media (prefers-reduced-motion:reduce){{.led-idle{{animation:none}}}}
.lang{{display:inline-flex;align-items:center;gap:5px;font-size:11.5px;color:var(--muted);user-select:none}}
.lang label{{cursor:pointer;padding:2px 3px;border-radius:4px;transition:color .15s ease}}
.lang label:hover{{color:var(--sec)}}
.lang .sep{{opacity:.38}}
h1{{margin:0 0 8px;font-size:20px;font-weight:650;letter-spacing:-.02em;line-height:1.3}}
.desc{{margin:0;font-size:13.5px;line-height:1.62;color:var(--sec)}}
.host{{margin-top:16px;padding:9px 12px;border-radius:10px;background:var(--tray);font-family:var(--mono);font-size:12px;line-height:1.45;overflow-wrap:anywhere;user-select:all}}
.host-id{{color:var(--ink);font-weight:500}}
.host-dom{{color:var(--muted)}}
.actions{{margin-top:18px;display:flex;align-items:center;gap:10px}}
.btn{{display:inline-flex;align-items:center;justify-content:center;padding:9px 16px;border-radius:10px;background:var(--btn-bg);color:var(--btn-fg);text-decoration:none;font-size:13px;font-weight:600;letter-spacing:-.005em;transition:background .15s ease,transform .1s ease}}
.btn:hover{{background:var(--btn-hv)}}
.btn:active{{transform:scale(.98)}}
.about{{padding:16px 26px 18px;border-top:1px solid var(--div);background:var(--foot)}}
.blurb{{margin:0;font-size:12px;line-height:1.6;color:var(--muted)}}
.blurb strong{{color:var(--sec);font-weight:600}}
.meta{{margin-top:11px;display:flex;align-items:center;justify-content:space-between;gap:12px;font-size:11.5px;color:var(--muted)}}
.code{{font-family:var(--mono);font-size:11px;opacity:.48}}
.ext{{color:var(--sec);text-decoration:none;font-weight:500;display:inline-flex;align-items:center;gap:3px}}
.ext:hover{{color:var(--ink);text-decoration:underline;text-underline-offset:3px}}
@media (max-width:460px){{body{{padding:16px}}.main{{padding:22px 20px 20px}}.about{{padding:14px 20px 16px}}}}
</style>
</head>
<body>
<input class="lt" type="radio" name="l" id="l-zh"{zh_checked}>
<input class="lt" type="radio" name="l" id="l-en"{en_checked}>
<div class="wrap">
<main class="card">
<section class="main">
<div class="top">
<span class="brand">
<svg class="mark" width="30" height="30" viewBox="0 0 64 64" fill="none" aria-hidden="true">
<rect x="2" y="2" width="60" height="60" rx="16" fill="var(--m-chassis)" stroke="var(--m-stroke)" stroke-width="2"/>
<circle{led_cls} cx="11.5" cy="11.5" r="3" fill="{led_color}"/>
<rect x="13" y="16" width="38" height="36" rx="7" fill="var(--m-well)"/>
<rect x="16.5" y="19.5" width="14" height="29" rx="3.2" fill="var(--m-tray)"/>
<rect x="33.5" y="19.5" width="14" height="29" rx="3.2" fill="var(--m-tray)"/>
<rect x="36.5" y="21.5" width="8" height="5.5" rx="1.6" fill="var(--m-latch)"/>
<path d="M20 40.5h7M20 44h7M37 40.5h7M37 44h7" stroke="var(--m-vent)" stroke-width="1.8" stroke-linecap="round"/>
</svg>
<svg class="wm" width="95" height="17" viewBox="0 0 86.02 15.40" fill="none" role="img" aria-label="NASDroid">
<path fill="currentColor" d="{WORDMARK_PRIMARY_PATH}"/>
<path class="wm-sec" fill="currentColor" d="{WORDMARK_SECONDARY_PATH}"/>
</svg>
</span>
<span class="lang" role="group" aria-label="Language"><label for="l-zh">中</label><span class="sep" aria-hidden="true">/</span><label for="l-en">EN</label></span>
</div>
<h1><span class="i-zh">{h1_zh}</span><span class="i-en">{h1_en}</span></h1>
<p class="desc"><span class="i-zh">{desc_zh}</span><span class="i-en">{desc_en}</span></p>
{host_block}
{action_block}
</section>
<footer class="about">
<p class="blurb"><strong>NASDroid</strong> · <span class="i-zh">{blurb_zh}</span><span class="i-en">{blurb_en}</span></p>
<div class="meta">
<span class="code">HTTP {status_code}</span>
{portal_link}
</div>
</footer>
</main>
</div>
</body>
</html>
"##
    )
}

/// Writes an HTTP status response for a rejected/offline ingress request.
/// Serves the restrained NASDroid HTML page for top-level browser navigations and
/// keeps crisp `text/plain` responses for API, WebDAV, S3, Subsonic, and CLI clients.
pub(crate) async fn write_ingress_status_response<W>(
    stream: &mut W,
    kind: RelayStatusPageKind,
    plain_body: &str,
    raw_host: &str,
    portal_url: Option<&str>,
    meta: &IngressRequestMeta,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let (code, reason) = kind.status_line();
    if meta.wants_html {
        let html = render_relay_status_html(
            kind,
            raw_host,
            portal_url,
            meta.prefer_zh,
            meta.is_visitor_link,
        );
        let head = format!(
            "HTTP/1.1 {code} {reason}\r\n\
             Content-Type: text/html; charset=utf-8\r\n\
             Content-Length: {}\r\n\
             Cache-Control: no-store, no-cache, must-revalidate\r\n\
             X-Robots-Tag: noindex, nofollow\r\n\
             X-Content-Type-Options: nosniff\r\n\
             Referrer-Policy: no-referrer\r\n\
             Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n\
             Vary: Accept, Accept-Language, Sec-Fetch-Dest, Sec-Fetch-Mode\r\n\
             Connection: close\r\n\r\n",
            html.len()
        );
        stream.write_all(head.as_bytes()).await?;
        if !meta.is_head {
            stream.write_all(html.as_bytes()).await?;
        }
        let _ = stream.shutdown().await;
        return Ok(());
    }

    let head = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store, no-cache, must-revalidate\r\n\
         Vary: Accept, Accept-Language, Sec-Fetch-Dest, Sec-Fetch-Mode\r\n\
         Connection: close\r\n\r\n",
        plain_body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    if !meta.is_head {
        stream.write_all(plain_body.as_bytes()).await?;
    }
    let _ = stream.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_request_meta_distinguishes_browser_docs_visitor_links_and_api() {
        let browser_zh = parse_ingress_request_meta(
            b"GET / HTTP/1.1\r\nHost: mesh-abc.go.nasdroid.link\r\nAccept: text/html,application/xhtml+xml;q=0.9,*/*;q=0.8\r\nAccept-Language: zh-CN,zh;q=0.9,en;q=0.8\r\nSec-Fetch-Dest: document\r\n\r\n",
        );
        assert!(browser_zh.wants_html);
        assert!(!browser_zh.is_head);
        assert!(browser_zh.prefer_zh);
        assert!(!browser_zh.is_visitor_link);

        let visitor_share_head = parse_ingress_request_meta(
            b"HEAD /share/demo HTTP/1.1\r\nHost: mesh-abc.go.nasdroid.link\r\nAccept: text/html\r\nAccept-Language: en-US,en;q=0.9,zh-CN;q=0.5\r\n\r\n",
        );
        assert!(visitor_share_head.wants_html);
        assert!(visitor_share_head.is_head);
        assert!(!visitor_share_head.prefer_zh);
        assert!(visitor_share_head.is_visitor_link);

        let visitor_drop = parse_ingress_request_meta(
            b"GET /drop/inbox?k=1 HTTP/1.1\r\nHost: home.go.nasdroid.link\r\nAccept: text/html\r\n\r\n",
        );
        assert!(visitor_drop.wants_html);
        assert!(visitor_drop.is_visitor_link);

        let curl_req = parse_ingress_request_meta(
            b"GET / HTTP/1.1\r\nHost: mesh-abc.go.nasdroid.link\r\nAccept: */*\r\n\r\n",
        );
        assert!(!curl_req.wants_html);

        let api_req = parse_ingress_request_meta(
            b"GET /api/status HTTP/1.1\r\nHost: mesh-abc.go.nasdroid.link\r\nAccept: text/html\r\n\r\n",
        );
        assert!(!api_req.wants_html);

        let dav_req = parse_ingress_request_meta(
            b"PROPFIND /dav/ HTTP/1.1\r\nHost: mesh-abc.go.nasdroid.link\r\nAccept: text/html\r\n\r\n",
        );
        assert!(!dav_req.wants_html);

        let img_subresource = parse_ingress_request_meta(
            b"GET /photo.jpg HTTP/1.1\r\nHost: mesh-abc.go.nasdroid.link\r\nAccept: text/html,*/*\r\nSec-Fetch-Dest: image\r\n\r\n",
        );
        assert!(!img_subresource.wants_html);

        let fetch_subresource = parse_ingress_request_meta(
            b"GET /share/demo HTTP/1.1\r\nHost: mesh-abc.go.nasdroid.link\r\nAccept: text/html\r\nSec-Fetch-Dest: empty\r\n\r\n",
        );
        assert!(!fetch_subresource.wants_html);

        let fetch_cors = parse_ingress_request_meta(
            b"GET / HTTP/1.1\r\nHost: mesh-abc.go.nasdroid.link\r\nAccept: text/html,*/*;q=0.8\r\nSec-Fetch-Dest: empty\r\nSec-Fetch-Mode: cors\r\n\r\n",
        );
        assert!(!fetch_cors.wants_html);

        let sw_forwarded_reload = parse_ingress_request_meta(
            b"GET / HTTP/1.1\r\nHost: mesh-abc.go.nasdroid.link\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: zh-CN,zh;q=0.9\r\nSec-Fetch-Dest: empty\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Site: same-origin\r\nCache-Control: max-age=0\r\n\r\n",
        );
        assert!(sw_forwarded_reload.wants_html);
        assert!(sw_forwarded_reload.prefer_zh);

        let iframe_navigate = parse_ingress_request_meta(
            b"GET / HTTP/1.1\r\nHost: mesh-abc.go.nasdroid.link\r\nAccept: text/html\r\nSec-Fetch-Dest: iframe\r\nSec-Fetch-Mode: navigate\r\n\r\n",
        );
        assert!(!iframe_navigate.wants_html);

        let sw_script_req = parse_ingress_request_meta(
            b"GET /sw.js HTTP/1.1\r\nHost: mesh-abc.go.nasdroid.link\r\nAccept: text/html,*/*\r\n\r\n",
        );
        assert!(!sw_script_req.wants_html);

        let manifest_req = parse_ingress_request_meta(
            b"GET /manifest.webmanifest HTTP/1.1\r\nHost: mesh-abc.go.nasdroid.link\r\nAccept: text/html,*/*\r\n\r\n",
        );
        assert!(!manifest_req.wants_html);

        let html_q_zero = parse_ingress_request_meta(
            b"GET / HTTP/1.1\r\nHost: mesh-abc.go.nasdroid.link\r\nAccept: text/html;q=0, application/json\r\n\r\n",
        );
        assert!(!html_q_zero.wants_html);
    }

    #[test]
    fn sanitize_host_and_portal_url_block_xss_and_unsafe_schemes() {
        assert_eq!(
            sanitize_display_host("Mesh-32511970C67E9B99.go.nasdroid.link:443").as_deref(),
            Some("mesh-32511970c67e9b99.go.nasdroid.link")
        );
        assert_eq!(
            sanitize_display_host("<script>alert(1)</script>.go.nasdroid.link"),
            None
        );
        assert_eq!(sanitize_display_host("bad host/path"), None);
        assert_eq!(sanitize_display_host(""), None);

        assert_eq!(
            format_host_inner_html("home.go.nasdroid.link"),
            r#"<span class="host-id">home</span><span class="host-dom">.go.nasdroid.link</span>"#
        );
        assert_eq!(
            format_host_inner_html("go.nasdroid.link"),
            r#"<span class="host-id">go.nasdroid.link</span>"#
        );

        assert_eq!(
            sanitize_portal_url("https://nasdroid.com").as_deref(),
            Some("https://nasdroid.com")
        );
        assert_eq!(sanitize_portal_url("javascript:alert(1)"), None);
        assert_eq!(
            sanitize_portal_url("https://nasdroid.com\" onclick=\"x"),
            None
        );
    }

    #[test]
    fn render_status_html_is_restrained_bilingual_visitor_aware_and_zero_script() {
        let zh_owner = render_relay_status_html(
            RelayStatusPageKind::Offline,
            "mesh-32511970c67e9b99.go.nasdroid.link",
            Some(DEFAULT_OFFICIAL_PORTAL_URL),
            true,
            false,
        );
        assert!(zh_owner.contains(r#"<html lang="zh-CN">"#));
        assert!(zh_owner.contains(r#"id="l-zh" checked"#));
        assert!(zh_owner.contains("设备当前未在线"));
        assert!(zh_owner.contains(r#"class="led-idle""#));
        assert!(zh_owner.contains(r#"@media (prefers-reduced-motion:reduce){.led-idle{animation:none}}"#));
        assert!(zh_owner.contains(
            r#"<span class="host-id">mesh-32511970c67e9b99</span><span class="host-dom">.go.nasdroid.link</span>"#
        ));
        assert!(zh_owner.contains("https://nasdroid.com"));
        // Authentic NASDroid bespoke vector wordmark + theme-adaptive 2-bay hardware emblem
        assert!(zh_owner.contains(r#"viewBox="0 0 86.02 15.40" fill="none" role="img" aria-label="NASDroid""#));
        assert!(zh_owner.contains(WORDMARK_PRIMARY_PATH));
        assert!(zh_owner.contains(WORDMARK_SECONDARY_PATH));
        assert!(zh_owner.contains(r#"class="wm-sec""#));
        assert!(!zh_owner.contains("<span>NASDroid</span>"));
        assert!(zh_owner.contains("--wm-sec:.68;--m-chassis:#FFFFFF;--m-stroke:#DDDAD2;--m-well:#1C212B;--m-tray:#F9F8F5;--m-latch:#E0511B;--m-vent:#CBC7BE"));
        assert!(zh_owner.contains("--wm-sec:.74;--m-chassis:#171C26;--m-stroke:#2D3546;--m-well:#0B0E14;--m-tray:#252D3D;--m-latch:#FF6422;--m-vent:#455068"));
        assert!(zh_owner.contains(r#"fill="var(--m-chassis)" stroke="var(--m-stroke)""#));
        assert!(zh_owner.contains(r#"fill="var(--m-well)""#));
        assert!(zh_owner.contains(r#"fill="var(--m-tray)""#));
        assert!(zh_owner.contains(r#"fill="var(--m-latch)""#));
        assert!(zh_owner.contains(r#"stroke="var(--m-vent)""#));
        assert!(!zh_owner.contains("No cloud account"));
        assert!(!zh_owner.contains("无云端账号"));
        assert!(!zh_owner.contains(r#"class="pill"#));
        assert!(!zh_owner.contains("<script"));

        let en_visitor = render_relay_status_html(
            RelayStatusPageKind::Offline,
            "home.go.nasdroid.link",
            None,
            false,
            true,
        );
        assert!(en_visitor.contains(r#"<html lang="en">"#));
        assert!(en_visitor.contains(r#"id="l-en" checked"#));
        assert!(en_visitor.contains("Shared device is offline"));
        assert!(en_visitor.contains("分享设备当前离线"));
        assert!(!en_visitor.contains("No cloud account"));
        assert!(!en_visitor.contains("nasdroid.com"));

        let zh_quota_owner = render_relay_status_html(
            RelayStatusPageKind::QuotaExceeded,
            "mesh-32511970c67e9b99.go.nasdroid.link",
            Some(DEFAULT_OFFICIAL_PORTAL_URL),
            true,
            false,
        );
        assert!(zh_quota_owner.contains("HTTP 429"));
        assert!(zh_quota_owner.contains("双向计费"));
        assert!(zh_quota_owner.contains("WebRTC P2P"));
        assert!(zh_quota_owner.contains("自建中继"));
        assert!(zh_quota_owner.contains("bidirectional"));
        assert!(zh_quota_owner.contains("WebRTC P2P signaling remains available"));
        assert!(zh_quota_owner.contains("self-hosted relay"));
        assert!(zh_quota_owner.contains(r#"fill="var(--m-latch)""#));
        assert!(!zh_quota_owner.contains(r#"class="led-idle""#));

        let en_quota_visitor = render_relay_status_html(
            RelayStatusPageKind::QuotaExceeded,
            "home.go.nasdroid.link",
            Some(DEFAULT_OFFICIAL_PORTAL_URL),
            false,
            true,
        );
        assert!(en_quota_visitor.contains("分享设备中继配额已满"));
        assert!(en_quota_visitor.contains("Relay quota reached"));

        let unavailable = render_relay_status_html(
            RelayStatusPageKind::Unavailable,
            "home.go.nasdroid.link",
            Some(DEFAULT_OFFICIAL_PORTAL_URL),
            false,
            false,
        );
        assert!(unavailable.contains("HTTP 403"));
        assert!(!unavailable.contains(r#"class="actions""#));
        assert!(!unavailable.contains(r#"class="led-idle""#));

        let xss_host = render_relay_status_html(
            RelayStatusPageKind::Offline,
            "<script>evil()</script>",
            None,
            false,
            false,
        );
        assert!(!xss_host.contains("<script"));
        assert!(!xss_host.contains(r#"class="host""#));
    }
}
