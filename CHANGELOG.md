# Changelog

All notable changes to **CloakVault** will be documented in this file.

## [2.0.0] - 2026-12-02

### Added
- **Live OpenAI-Compatible Local AI Privacy Proxy** (`cloakvault proxy --upstream <URL>`): intercepts `/v1/chat/completions` on `127.0.0.1`, reversibly masks outgoing prompts in flight, and transparently restores placeholders in the model's reply.
- **SQLite WAL + FTS5 Audit Log** (`audit_db.py`, `cloakvault audit`): sub-millisecond Turkish diacritic-insensitive full-text search across local privacy events and JSON export.
- **Studio 2.0 Local Web UI**: 5-tab interface (AI Shield, Docs & EXIF, Audit FTS5, Vaults, AI Proxy & Telemetry) with TR/EN language switcher, color-highlighted token preview, and `Cmd/Ctrl+Enter` shortcut.
- **Expanded Detectors**: 10-digit Turkish VKN checksum validation, Shannon Entropy fallback scanner (`HIGH_ENTROPY_SECRET`), PyPI/npm/SendGrid/Discord/Telegram/Azure secret detectors.
- **Visual Assets & Benchmarks**: `assets/app_icon.png`, `assets/app_icon.ico`, `assets/ui_preview.png`, `assets/benchmark_chart.png`, `COMPATIBILITY.md`, `CODE_OF_CONDUCT.md`, and live client-side playground on `cloakvault.andacbasaran.com`.

## [1.0.0] - 2026-11-30

### Added
- **Zero-dependency core detection engine** with 20+ structured rules and algorithmic checksum validation (Luhn credit cards, ISO 13616 MOD-97 IBANs, 11-digit Turkish TCKN, JWT, IPv4, PEM keys, DB URIs, OpenAI/Anthropic/GitHub/AWS/Stripe/Slack/Google/HF tokens).
- **Reversible AI Masking & Local Encrypted Vaults** (`PBKDF2-HMAC-SHA256` + authenticated CTR stream cipher in pure stdlib, `0o600` permissions, TTL expiration).
- **Document & Metadata Scrubbers** for `.docx`, `.xlsx`, `.pdf` (true PyMuPDF physical redaction + pypdf fallback), `.png`/`.jpg`/`.webp` EXIF/GPS stripping, and all text/code/config formats.
- **Air-Gapped Local Web Studio** (`cloakvault ui`) bound strictly to `127.0.0.1` with zero external CDN/font requests.
- **UNIX-friendly CLI** (`cloakvault scan`, `redact`, `restore`, `scrub`, `vault`, `ui`) with `--fail-on-findings` for CI/pre-commit hooks.
- **Cross-platform packaging** (PyPI wheel/sdist, Windows/macOS/Linux standalone binaries, Homebrew, Scoop, Winget) and `cloakvault.andacbasaran.com` subdomain website.
