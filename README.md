<div align="center">

<img src="assets/logo.svg" alt="CloakVault Logo" width="96" height="96" />

# 🛡️ CloakVault — 100% Local, Reversible AI Privacy Shield & True Document Redactor

**🇬🇧 English (Active)** · **🇹🇷 [Türkçe README](README.tr.md)** · **[🛡️ Security](SECURITY.md)** · **[🤝 Contributing](CONTRIBUTING.md)** · **[📜 Changelog](CHANGELOG.md)**

**Share contracts, `.env` files, stack traces, PDFs, DOCX, XLSX, and screenshots with ChatGPT, Claude, or Gemini — without leaking a single secret, IBAN, TCKN, credit card, or company name. Reversible masking (`0.14 ms`), encrypted local vaults, true physical PDF/EXIF redaction, UNIX CLI, and an air-gapped Local Web Studio.**

[![Official Website](https://img.shields.io/badge/🌐_Official_Website-cloakvault.andacbasaran.com-10B981?style=for-the-badge)](https://cloakvault.andacbasaran.com)
[![GitHub Releases](https://img.shields.io/badge/📦_Releases-Win_%2F_macOS_%2F_Linux_%2F_Wheel-0EA5E9?style=for-the-badge&logo=github&logoColor=white)](https://github.com/Andacbasaran/CloakVault/releases/latest)
[![CI](https://github.com/Andacbasaran/CloakVault/actions/workflows/ci.yml/badge.svg)](https://github.com/Andacbasaran/CloakVault/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/Core_Deps-Zero_(Pure_Stdlib)-10B981?style=flat-square)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B?style=flat-square)](LICENSE)

</div>

---

## ✨ Why CloakVault?

Every day, developers, lawyers, founders, and analysts paste logs, contracts, invoices, and configs into AI chats — hoping they didn't accidentally leak a database password, customer IBAN, API key, or personal ID. And when people "redact" a PDF by drawing a black box over text, the underlying text is still copy-pasteable and hidden EXIF/Author metadata stays intact.

**CloakVault** solves both problems **100% offline on your machine**:

```mermaid
flowchart LR
    IN["📄 Sensitive Text / PDF / DOCX / Log"] --> MASK["🛡️ CloakVault Local Engine<br/>(0.14 ms · Checksum-Verified)"]
    MASK --> SAFE["✅ Masked Output<br/>([COMPANY_1], [IBAN_1], [OPENAI_KEY_1])"]
    MASK -. "Saved Locally (0o600 / PBKDF2)" .-> VAULT["🔐 ~/.cloakvault/vaults/"]
    SAFE --> AI["🤖 ChatGPT / Claude / Gemini"]
    AI --> REPLY["💬 AI Reply with Placeholders"]
    REPLY --> RESTORE["🔓 cloakvault restore"]
    VAULT -.-> RESTORE
    RESTORE --> FINAL["🎯 Real-Value Output (Zero Leaks)"]
```

### Key Capabilities
- **🔁 Reversible AI Masking:** Replaces sensitive entities with deterministic placeholders (`[COMPANY_1]`, `[EMAIL_1]`, `[IBAN_1]`, `[DB_URI_1]`) so LLMs keep full context. One command (or one click in Web Studio) restores the AI's reply back to real values.
- **✅ Checksum-Verified Precision (Near-Zero False Positives):** Algorithmically validates **Credit Cards (Luhn)**, **IBANs (ISO 13616 MOD-97)**, **Turkish IDs / TCKN (11-digit checksum)**, **JWTs**, **PEM Private Keys**, **Database URIs**, and 15+ cloud/AI secret formats (OpenAI, Anthropic, AWS, GitHub, Stripe, Slack, Google, HuggingFace).
- **📄 True Document & Image Scrubbing:**
  - **`.docx` & `.xlsx`:** Redacts split XML text runs and wipes hidden `docProps/core.xml` & `app.xml` author/company metadata — **zero external dependencies**.
  - **`.pdf`:** True coordinate-level physical redaction (`apply_redactions`) via PyMuPDF (`cloakvault[pdf]`) so underlying text is permanently destroyed, plus metadata/XMP stripping.
  - **`.png` / `.jpg` / `.webp`:** Strips EXIF, GPS coordinates, camera info, and PNG text chunks.
- **🔐 Pure-Stdlib Encrypted Local Vaults:** Optional passphrase protection (`PBKDF2-HMAC-SHA256`, 200k iterations + HMAC-SHA256 authenticated CTR cipher) with automatic TTL expiration and `0o600` file permissions.
- **🖥️ Air-Gapped Local Web Studio (`cloakvault ui`):** Zero-CDN dark UI bound strictly to `127.0.0.1` for drag-and-drop masking, AI reply restoration, file scrubbing, and vault management.
- **🚦 CI / Pre-Commit Secret Gate:** Run `cloakvault scan .env --fail-on-findings` to block secret leaks in pipelines (exit code `2`).

---

## ⚡ Quick Start

### Install
```bash
# 1. Pure-Python core (zero dependencies: CLI, Web Studio, DOCX, XLSX, Logs, Code, PNG)
pip install cloakvault

# 2. Full installation (adds physical PDF redaction + JPEG/WebP EXIF scrubbing)
pip install "cloakvault[full]"

# 3. Homebrew (macOS / Linux)
brew install ./packaging/homebrew/cloakvault.rb

# 4. Scoop (Windows)
scoop install ./packaging/scoop/cloakvault.json
```
Or download standalone executables (Windows `.exe`, macOS `arm64`, Linux `x86_64`) from [GitHub Releases](https://github.com/Andacbasaran/CloakVault/releases/latest).

### 10-Second CLI Workflow
```bash
# Mask a contract or log before pasting into ChatGPT/Claude (reversible)
cloakvault redact incident.log -o incident.safe.log --entity "Acme Corp:COMPANY"
# -> Reversible session saved: cv_20261130_211041_cd1a60

# Restore the AI's reply back to your real values
cloakvault restore ai_reply.md --session cv_20261130_211041_cd1a60 -o final_reply.md

# Launch the 100% offline Local Web Studio
cloakvault ui

# Strip EXIF & GPS metadata from a photo
cloakvault scrub photo.jpg -o photo.clean.jpg

# Live Clipboard Guard: auto-mask anything you copy before pasting into AI
cloakvault clip --watch

# Scan an entire repository & generate a shareable HTML audit report
cloakvault scan . --report audit.html --fail-on-findings

# Install a 1-command Git pre-commit secret & PII blocker
cloakvault git-hook install

# Generate a starter .cloakvault.toml for custom company names & allowlists
cloakvault init
```

---

## 📊 Performance Benchmarks

Measured on macOS Apple Silicon (`Python 3.13.7`, pure stdlib core, reproducible via `python scripts/benchmark.py`):

| Benchmark | Result |
| --- | --- |
| Single prompt reversible mask (P50 / P95) | **0.138 ms** / 0.208 ms |
| 61.5 KB document with 1,800 sensitive entities (P50) | **83.3 ms** |
| Restore 1,800 placeholders in 61.5 KB document (P50) | **0.567 ms** |
| PBKDF2-HMAC-SHA256 (200k iter) vault encrypt / decrypt | **46.9 ms** / 46.8 ms |
| Outbound network requests | **0 (100% Air-Gapped)** |

---

## 📄 License
MIT License — see [LICENSE](LICENSE).
