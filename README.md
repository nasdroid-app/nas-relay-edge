# NASDroid Relay & Community Hub

Open-source standalone relay server (`nas-relay-edge`), deployment templates, Android 24/7 keep-alive compatibility matrix, and community playbooks for **[NASDroid](https://nasdroid.com)**.

- Website: https://nasdroid.com
- Security Model & 5-Minute Self-Audit: https://nasdroid.com/security
- Community Channels: https://nasdroid.com/community
- Google Play: https://play.google.com/store/apps/details?id=com.nasdroid

---

## Open-Source Boundary (Transparent Disclosure)

We believe in being upfront about what is open source and what is not:

| Component | License / Model | Why |
|---|---|---|
| **Standalone Relay (`nas-relay-edge`), tunnel wire protocol (`nas-proto`), mesh transport (`nas-mesh`), Docker/deployment configs & community docs** | **Open Source (Apache-2.0)** | Anyone who prefers not to rely on official relay servers can audit, build, and host their own unlimited relay on any $4 VPS in 3 minutes—zero lock-in. |
| **NASDroid Android App & Official Managed Coordinator** | **Closed Source (Free Local-First Core)** | All local NAS protocols (SMB, WebDAV, S3, SFTP, FTP/FTPS, DLNA, OpenSubsonic, OPDS, MCP), Web Console, PWA, instant local search, and self-hosted relay support are permanently free with zero accounts, zero ads, and zero trackers. Optional Pro only funds managed official relay bandwidth. |

---

## Features of Standalone `nas-relay-edge`

- **Single lightweight binary** (~3–5 MB static Linux binary, `< 10 MB` RAM, zero database, zero external runtime)
- **Unlimited bandwidth & speed** in standalone mode (no quota cap, no speed cap)
- **TLS 1.3 reverse tunnel** on TCP `:7443` with Ed25519 device authentication
- **Built-in UDP STUN responder** on UDP `:3478` for WebRTC P2P direct transfers
- **Custom domain friendly**: works with a single domain (`nas.yourdomain.com`) for one phone, or wildcard (`*.nas.yourdomain.com`) for multiple phones behind any HTTPS reverse proxy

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

## Custom Domain & HTTPS Setup

1. Point an `A` (and optional `AAAA`) record for `nas.yourdomain.com` directly to your VPS IP (DNS Only / unproxied so TCP `:7443` reaches your VPS directly).
2. Put a reverse proxy in front of `127.0.0.1:7480` for automatic HTTPS (see ready-to-use templates in [`deploy/reverse-proxy/`](deploy/reverse-proxy/)).
3. In the NASDroid app:
   - Open **Share → Web Console → Remote Access → Self-Hosted Relay**
   - Enter `nas.yourdomain.com` (omit `:7443` when using the default tunnel port `7443` so generated remote & share links resolve cleanly to `https://nas.yourdomain.com`)
   - Tap **Connect**

**Hosting multiple phones on one VPS?** Point `*.nas.yourdomain.com` to your VPS with a wildcard TLS certificate; each phone is routed automatically by its `mesh-<id>.nas.yourdomain.com` hostname.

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
