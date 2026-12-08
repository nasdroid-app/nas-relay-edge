# NASDroid Community Playbooks

Step-by-step setup guides for connecting your favorite apps, TVs, e-readers, cameras, and AI assistants to NASDroid.

## Core Scenarios

| Scenario | Protocol / Feature | Popular Clients | Status |
|---|---|---|---|
| **AI Assistant + Local Photos & Docs** | MCP Server (Streamable HTTP + OAuth 2.1) | Claude Desktop, Cursor, Windsurf, MCP Clients | Ready for PRs |
| **Private Obsidian Notes Sync** | WebDAV (HTTPS) / S3 | Obsidian + Remotely Save (macOS / iOS / Windows / Android) | Ready for PRs |
| **Personal Lossless Music Library** | OpenSubsonic | Symfonium, Amperfy (iOS/CarPlay), Feishin, DSub | Ready for PRs |
| **Wireless E-Reader Book Catalog** | OPDS 1.2 + WebDAV | KOReader, Onyx Boox, Moon+ Reader, Calibre | Ready for PRs |
| **Home Cinema & Apple TV / iOS Playback** | SMB 2.1 / WebDAV / DLNA / Safari HLS | Infuse, Kodi, VLC, Smart TV, iOS Files, Safari PWA | Ready for PRs |
| **Encrypted Laptop Backups & Camera Dump** | S3 / SFTP / FTPS | Restic, rclone, Duplicati, Sony/Canon Wireless FTP | Ready for PRs |

## Submit a Playbook

Have a clean setup guide or workflow tip? Submit a PR adding a Markdown file under `docs/playbooks/` or open a **[Playbook Submission](../../issues/new?template=playbook_submission.md)** issue!
