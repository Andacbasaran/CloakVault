# Security Policy

## Local-Only & Air-Gapped Guarantee
CloakVault is designed so sensitive documents, secrets, and PII **never leave your machine**:
- The core CLI and detection engine make **0 outbound network requests**.
- `cloakvault ui` binds strictly to `127.0.0.1` by default, serves a self-contained HTML/JS bundle with a strict `Content-Security-Policy`, and loads zero external fonts, scripts, or analytics.
- Local reversible session vaults are stored under `~/.cloakvault/vaults/` with `0o600` permissions, support optional passphrase encryption (`PBKDF2-HMAC-SHA256`, 200,000 iterations + HMAC-SHA256 authentication), and expire automatically via TTL.

## Reporting a Vulnerability
Please report security issues privately via GitHub Security Advisories on `https://github.com/Andacbasaran/CloakVault/security/advisories/new` rather than opening a public issue.
