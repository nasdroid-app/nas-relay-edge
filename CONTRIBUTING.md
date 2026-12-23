# Contributing to NASDroid Relay & Community

Thank you for helping make NASDroid more transparent, reliable, and easy to self-host!

We are a small, independent team, so we focus community contributions on **high-impact, low-friction areas** where your real-world setups and devices help everyone.

## What We Actively Welcome

1. **Self-Host Deployment Templates (`deploy/`)**
   - Docker Compose variants, systemd hardening, Kubernetes/Helm charts, NixOS modules, Unraid/1Panel/CasaOS templates, and reverse-proxy examples (Nginx, Caddy, Traefik, HAProxy).
2. **Android 24/7 Keep-Alive & Battery Reports (`docs/device-compatibility.md`)**
   - Tested background survival steps, charging-limit/bypass-power tips, and uptime observations for specific Android phones & ROMs (Pixel, Xiaomi/HyperOS, Samsung One UI, OnePlus/OPPO, Sony, Motorola, LineageOS, etc.).
3. **Client Setup Playbooks**
   - Practical client guides live in [`nasdroid-app/nasdroid/docs/guides`](https://github.com/nasdroid-app/nasdroid/tree/main/docs/guides) (Obsidian, KOReader, Infuse, Symfonium, Amperfy, Kodi, Restic/rclone, camera FTP, Claude/Cursor MCP). Submit new playbooks or edits there!
4. **Bug Reports, Protocol Interop & Security Audits**
   - Reproducible bug reports for `nas-relay-edge`, `nas-p2p`, or client protocol compatibility (Finder, Windows Explorer, iOS Files, Safari PWA, WebRTC P2P).
   - For potential security vulnerabilities, please follow [`SECURITY.md`](SECURITY.md) instead of opening a public issue.

## Before Opening a Large Code PR

- Please **open an Issue first** to align on scope before spending time on large code changes to `crates/`.
- Small bug fixes, test cases, documentation improvements, deployment templates, and compatibility-table PRs can be opened directly.
- Run `cargo test --workspace` locally before submitting Rust PRs.

## Scope Note

This repository hosts the open-source remote transport layer (`nas-relay-edge`, `nas-mesh`, `nas-p2p`, `nas-proto`), deployment templates, and the Android keep-alive compatibility matrix. The NASDroid Android app and official managed coordinator remain closed source; please file Android app bug reports, feature requests, and setup discussions in [`nasdroid-app/nasdroid`](https://github.com/nasdroid-app/nasdroid/issues).
