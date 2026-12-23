# NASDroid Setup Playbooks

Practical, copy-pasteable guides for turning an old Android phone into a reliable 24/7 personal NAS and connecting your daily apps, TVs, e-readers, backup tools, and AI assistants.

All full client guides live in **[`nasdroid-app/nasdroid/docs/guides`](https://github.com/nasdroid-app/nasdroid/tree/main/docs/guides)** alongside the Android app release notes and issue tracker:

| Scenario | Protocols / Features | Recommended Clients | Guide |
|---|---|---|---|
| **Old Phone 24/7 Hardware & Battery Safety** | USB-C PD Hub · 80% Charge Limit · Keep-Alive | Pixel, Samsung, Xiaomi, Sony Xperia, LineageOS | [Hardware & Battery Guide](https://github.com/nasdroid-app/nasdroid/blob/main/docs/guides/spare-phone-nas-hardware-battery.md) |
| **AI Assistant + Local Phone Files (No Cloud)** | MCP Server (Streamable HTTP + OAuth 2.1 / Bearer) | Claude Desktop, Cursor, Windsurf, MCP Clients | [MCP Setup Guide](https://github.com/nasdroid-app/nasdroid/blob/main/docs/guides/mcp-claude-cursor-local-files.md) |
| **Private Obsidian Notes Sync** | WebDAV (HTTPS) / S3 | Obsidian + Remotely Save (macOS / iOS / Win / Android) | [Obsidian Sync Guide](https://github.com/nasdroid-app/nasdroid/blob/main/docs/guides/obsidian-webdav-s3-sync.md) |
| **Home Cinema, Photos & Desktop Drives** | SMB 2.1 · WebDAV · DLNA · Safari PWA | Windows, macOS Finder, Infuse, Kodi, VLC, Smart TV | [Home Cinema & LAN Mount Guide](https://github.com/nasdroid-app/nasdroid/blob/main/docs/guides/home-cinema-smb-webdav-dlna-pwa.md) |
| **Lossless Music & E-Ink Book Library** | OpenSubsonic · OPDS 1.2 | Symfonium, Amperfy, Feishin, KOReader, Moon+ Reader | [Music & E-Books Guide](https://github.com/nasdroid-app/nasdroid/blob/main/docs/guides/music-opensubsonic-books-opds.md) |
| **Encrypted Laptop Backups & Camera Dump** | S3 · SFTP · FTPS | Restic, rclone, Cyberduck, Sony/Canon Wireless FTP | [Backups & Camera Guide](https://github.com/nasdroid-app/nasdroid/blob/main/docs/guides/backups-restic-rclone-s3-sftp.md) |
| **中文实战总指南** | 免 Root · 电池防鼓包 · 挂载 · MCP · 断网自检 | 全平台客户端 | [闲置旧手机改私有 NAS 指南](https://github.com/nasdroid-app/nasdroid/blob/main/docs/guides/old-phone-nas-zh.md) |

## Device Keep-Alive & Self-Hosting Docs (In This Repo)

- [Android 24/7 Keep-Alive & Battery Compatibility Matrix](../device-compatibility.md)
- [Reverse Proxy Templates (Caddy & Nginx)](../../deploy/reverse-proxy/)
- [systemd Service Unit](../../deploy/nas-relay-edge.service) & [`docker-compose.yml`](../../docker-compose.yml)

## Contribute a Playbook or Device Report

Tested a new client setup or a phone ROM for 24/7 stability? Open an issue or PR on [`nasdroid-app/nasdroid`](https://github.com/nasdroid-app/nasdroid/issues) or submit a [Device Compatibility Report](../../issues/new?template=device_compatibility.md).
