# Changelog

All notable changes to **CloakVault** will be documented in this file.

## [1.0.0] - 2026-11-30

### Added
- **Zero-dependency core detection engine** with 20+ structured rules and algorithmic checksum validation (Luhn credit cards, ISO 13616 MOD-97 IBANs, 11-digit Turkish TCKN, JWT, IPv4, PEM keys, DB URIs, OpenAI/Anthropic/GitHub/AWS/Stripe/Slack/Google/HF tokens).
- **Reversible AI Masking & Local Encrypted Vaults** (`PBKDF2-HMAC-SHA256` + authenticated CTR stream cipher in pure stdlib, `0o600` permissions, TTL expiration).
- **Document & Metadata Scrubbers** for `.docx`, `.xlsx`, `.pdf` (true PyMuPDF physical redaction + pypdf fallback), `.png`/`.jpg`/`.webp` EXIF/GPS stripping, and all text/code/config formats.
- **Air-Gapped Local Web Studio** (`cloakvault ui`) bound strictly to `127.0.0.1` with zero external CDN/font requests.
- **UNIX-friendly CLI** (`cloakvault scan`, `redact`, `restore`, `scrub`, `vault`, `ui`) with `--fail-on-findings` for CI/pre-commit hooks.
- **Cross-platform packaging** (PyPI wheel/sdist, Windows/macOS/Linux standalone binaries, Homebrew, Scoop, Winget) and `cloakvault.andacbasaran.com` subdomain website.
