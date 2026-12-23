# nas-relay-edge — Open-Source Self-Hosted Relay & WebRTC P2P Transport for NASDroid

Standalone Rust TLS 1.3 reverse-tunnel & UDP STUN relay server (`nas-relay-edge`), WebRTC DataChannel P2P engine (`nas-p2p`), Docker / systemd / Caddy / Nginx deployment templates, and Android 24/7 keep-alive compatibility matrix for **[NASDroid](https://nasdroid.com)** — the no-root, zero-account Android NAS server app.

- **Website:** https://nasdroid.com
- **Self-Host Guide:** https://nasdroid.com/self-host
- **Android App Releases & SHA-256:** https://nasdroid.com/releases
- **Security & Privacy Boundaries:** https://nasdroid.com/security
- **Main App Hub, Playbooks & Issue Tracker:** https://github.com/nasdroid-app/nasdroid

---

## Open-Source Boundary (Transparent Disclosure)

We believe in being upfront about what is open source and what is not:

| Component | License / Model | Why |
|---|---|---|
| **Standalone Relay (`nas-relay-edge`), tunnel wire protocol (`nas-proto`), mesh transport (`nas-mesh`), WebRTC P2P transport (`nas-p2p`), Docker/deployment configs & community docs** | **Open Source (Apache-2.0)** | The entire remote transport layer—both encrypted reverse-tunnel relay and peer-to-peer WebRTC DataChannel proxy—is auditable and buildable from source. Anyone who prefers not to rely on official relay servers can host their own unlimited relay on any $4 VPS in 3 minutes—zero lock-in. |
| **NASDroid Android App & Official Managed Coordinator** | **Closed Source (Free Local-First Core)** | All local NAS protocols (SMB, WebDAV, S3, SFTP, FTP/FTPS, DLNA, OpenSubsonic, OPDS, MCP), Web Console, PWA, instant local search, and self-hosted relay support are permanently free with zero accounts, zero ads, and zero trackers. Optional Pro only funds managed official relay bandwidth. |

---

## Features of Standalone `nas-relay-edge`

- **Single lightweight binary** (~3–5 MB static Linux binary, `< 10 MB` RAM, zero database, zero external runtime)
- **Unlimited bandwidth & speed** in standalone mode (no quota cap, no speed cap)
- **TLS 1.3 reverse tunnel** on TCP `:7443` with Ed25519 device authentication
- **Built-in UDP STUN responder** on UDP `:3478` for WebRTC P2P direct transfers
- **Custom domain friendly**: works with a single domain (`nas.yourdomain.com`) for one phone, or wildcard (`*.nas.yourdomain.com`) for multiple phones behind any HTTPS reverse proxy

## Open-Source Transport Crates (`crates/`)

- `crates/nas-proto` — Ed25519/X25519 device identity (`mesh_id`), signed control/tunnel framing, and revocation primitives
- `crates/nas-mesh` — TLS 1.3 reverse tunnel client/server, SNI/Host routing, metering, and status pages
- `crates/nas-p2p` — Pure-Rust WebRTC DataChannel P2P transport (`webrtc` + `ring`, zero OpenSSL) multiplexing browser HTTP/1.1 requests over DTLS/SCTP `"nas-data"` frames with strict `/api/*` path validation, spoofed-header stripping, and backpressure-paced loopback streaming
- `crates/nas-relay-edge` — Standalone single-binary relay edge server + built-in UDP STUN responder

### Test Direct WebRTC P2P from the CLI (`p2p_client` example)

You can test a direct peer-to-peer `"nas-data"` WebRTC connection against your own NASDroid host (HTTP or HTTPS) using the bundled example:

```bash
cargo run -p nas-p2p --example p2p_client -- \
  --url https://nas.yourdomain.com \
  --passcode 123456 \
  --path /api/status
```

Pass `--out ./file.bin` with `--path /api/files/...` to stream a file directly over WebRTC P2P (zero relay data bytes).

---

## 3-Minute Self-Host Quick Start

### Option A: Docker Compose (Recommended)

```bash
cp .env.example .env
docker compose up -d
```

Ports exposed:
- `7443/tcp` — Phone TLS 1.3 reverse tunnel
- `7480/tcp` — Local HTTP ingress (bind to `127.0.0.1:7480` behind your HTTPS reverse proxy, or expose directly if testing)
- `3478/udp` — Optional STUN responder for WebRTC P2P direct transfers

### Option B: Prebuilt Static Binary (GitHub Releases)

Download `nas-relay-edge-linux-x86_64` or `nas-relay-edge-linux-aarch64` together with `SHA256SUMS.txt` from **Releases**:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
chmod +x nas-relay-edge-linux-x86_64
NAS_RELAY_STANDALONE=true \
NAS_RELAY_LISTEN=0.0.0.0:7443 \
NAS_RELAY_HTTP_LISTEN=127.0.0.1:7480 \
NAS_RELAY_STUN_LISTEN=0.0.0.0:3478 \
./nas-relay-edge-linux-x86_64
```

### Option C: Build From Source

```bash
cargo build --release --bin nas-relay-edge
./target/release/nas-relay-edge
```

---

## How Remote Access Works (End-to-End)

Your home phone sits behind router NAT/CGNAT with no public IPv4. Once `nas-relay-edge` is running on your VPS, your phone opens an outbound **TLS 1.3 reverse tunnel** to TCP `:7443`, and every remote client reaches your phone straight through your VPS domain (or tries direct WebRTC P2P via UDP `:3478` for large browser transfers):

```text
Away-from-home Browser / iPhone PWA / Obsidian / Infuse / Claude / Restic
        │  HTTPS :443  (https://nas.yourdomain.com, /dav/, /mcp, /opds, /s3/)
        ▼
  Your VPS  (Caddy or Nginx :443 ──▶ nas-relay-edge 127.0.0.1:7480)
        ▲  Outbound TLS 1.3 reverse tunnel from phone (TCP :7443)
        │  + UDP :3478 STUN responder for direct browser WebRTC P2P
  Your Android Phone at Home (NASDroid)
```

### Step 1: Point a Domain & Add HTTPS (or Test With Bare IP First)

- **Recommended (Custom Domain + HTTPS):**
  1. Point an `A` (and optional `AAAA`) record for `nas.yourdomain.com` directly to your VPS IP (**DNS Only / unproxied**, so TCP `:7443` reaches your VPS directly).
  2. Put Caddy or Nginx in front of `127.0.0.1:7480` for automatic HTTPS (ready-to-use configs in [`deploy/reverse-proxy/`](deploy/reverse-proxy/)).
- **Quick Test Without a Domain (Bare IP):**
  - Open TCP `:7443` and `:7480` on your VPS firewall (`NAS_RELAY_HTTP_LISTEN=0.0.0.0:7480`). Standalone mode automatically routes bare-IP HTTP requests (`http://<VPS_IP>:7480`) to your connected phone—great for verifying the tunnel before setting up TLS.

### Step 2: Connect the NASDroid App to Your VPS

1. Open **NASDroid → Share → Web Console → Remote Access → Self-Hosted Relay**.
2. Enter `nas.yourdomain.com` (omit `:7443` when using the default tunnel port `7443` so generated share & protocol links resolve cleanly to `https://nas.yourdomain.com`; for bare-IP testing enter `<VPS_IP>:7443`).
3. Tap **Connect**.

### Step 3: Open Your Phone From Anywhere

In standalone mode (`NAS_RELAY_STANDALONE=true`), a single connected phone is routed automatically on your custom domain (or bare IP)—no device ID or subdomain needed:

| What You Want to Do | Remote URL to Enter | Clients |
|---|---|---|
| **Web Console & iPhone/iPad PWA** | `https://nas.yourdomain.com` *(bare IP test: `http://<VPS_IP>:7480`)* | Chrome, Safari (`Add to Home Screen`), Edge *(auto-upgrades large transfers to WebRTC P2P when possible)* |
| **WebDAV Folder Sync / Mount** | `https://nas.yourdomain.com/dav/` | Obsidian (Remotely Save), Infuse, macOS Finder, RaiDrive |
| **AI MCP Server (OAuth 2.1 / Bearer)** | `https://nas.yourdomain.com/mcp` | Claude Custom Connectors, Cursor, Windsurf |
| **Personal Music (OpenSubsonic)** | `https://nas.yourdomain.com` | Symfonium, Amperfy (iOS/CarPlay), Feishin, Stream Music |
| **Wireless E-Books (OPDS 1.2)** | `https://nas.yourdomain.com/opds` | KOReader, Moon+ Reader, PocketBook, Panels |
| **S3-Compatible Backups** | `https://nas.yourdomain.com/s3/` | Restic, rclone (`force_path_style = true`), Obsidian |

**Hosting multiple phones on one VPS?** Point `*.nas.yourdomain.com` to your VPS with a wildcard TLS certificate; each phone is routed automatically by its `mesh-<id>.nas.yourdomain.com` hostname.

> Note: Raw LAN-only protocols (`SMB :4450`, `SFTP :2222`, `FTP :2121`, `DLNA`) stay local to your LAN (or your own WireGuard / Tailscale VPN). Every HTTP-based service above works seamlessly over your self-hosted HTTPS relay.

---

## Environment Variables

| Variable | Default (Standalone) | Description |
|---|---|---|
| `NAS_RELAY_STANDALONE` | `true` (when coordinator URL unset) | Unlimited standalone mode (no quota or speed cap) |
| `NAS_RELAY_LISTEN` | `0.0.0.0:7443` | TCP address for phone TLS 1.3 reverse tunnels |
| `NAS_RELAY_HTTP_LISTEN` | `0.0.0.0:7480` | HTTP ingress address (use `127.0.0.1:7480` behind a local reverse proxy) |
| `NAS_RELAY_STUN_LISTEN` | `0.0.0.0:3478` | UDP STUN address for WebRTC P2P (`none` / `off` to disable) |
| `NAS_RELAY_MAX_TUNNELS` | `500` | Maximum concurrent active device tunnels |
| `NAS_RELAY_EDGE_SECRET` | _(unset)_ | Optional shared secret required by tunnels connecting to this relay |
| `NAS_RELAY_TLS_CERT` / `NAS_RELAY_TLS_KEY` | _(ephemeral TLS 1.3)_ | Optional custom PEM cert/key paths for `:7443` |
| `NAS_RELAY_PORTAL_URL` | `none` in standalone | Optional portal link shown on offline status pages (`none` hides it) |
| `NAS_RELAY_TRUST_CF_HEADER` | `false` | Set `true` only when HTTP ingress sits strictly behind Cloudflare |

---

## Community Docs & Contributions

- [Android 24/7 Keep-Alive & Battery Compatibility Matrix](docs/device-compatibility.md)
- [Client Playbooks Index (MCP, Obsidian, Infuse, KOReader, Symfonium, Restic)](docs/playbooks/README.md)
- [Contributing Guide](CONTRIBUTING.md) — deployment templates, device keep-alive reports, client playbooks, and reproducible bug reports are always welcome.
- [Security Policy](SECURITY.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
