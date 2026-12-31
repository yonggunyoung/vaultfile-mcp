# Security Policy

## Architecture & Threat Model

`vaultfile-mcp` is designed with a strict **zero-network, zero-dependency, read-only** security posture:

- **Zero npm dependencies**: Only built-in Node.js modules (`node:crypto`, `node:fs`, `node:readline`) are imported, eliminating third-party supply-chain risk.
- **Zero outbound network calls**: All 5 tools (`redact_pii`, `hash_file_checksum`, `parse_ofx_to_csv`, `shift_subtitles`, `create_ics_invite`) operate 100% locally over stdio JSON-RPC 2.0.
- **Read-only disk access**: `redact_pii` (when given `filePath`) and `hash_file_checksum` read local files without modifying, deleting, or writing any files on disk.
- **Non-root container execution**: The repository `Dockerfile` runs as the unprivileged `node` user on `node:22-alpine`.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `1.1.x` | Yes       |
| `< 1.1` | No        |

## Reporting a Vulnerability

Please report security issues privately rather than opening a public issue:

- **Email**: `contact@ddukkit.com` (subject: `[Security] vaultfile-mcp`)
- **GitHub**: Private Security Advisory on `yonggunyoung/vaultfile-mcp`

We aim to acknowledge reports within 48 hours and publish a verified fix promptly.
