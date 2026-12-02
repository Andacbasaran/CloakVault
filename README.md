<div align="center">

<img src="assets/app_icon.png" alt="CloakVault Logo" width="96" height="96" />

# 🛡️ CloakVault v2.0 — 100% Local AI Privacy Shield, Live LLM Proxy &amp; True Document Redactor

**🇬🇧 English (Active)** · **🇹🇷 [Türkçe README](README.tr.md)** · **[💻 Compatibility Matrix](COMPATIBILITY.md)** · **[🤝 Contributing](CONTRIBUTING.md)** · **[🛡️ Security](SECURITY.md)** · **[📜 Changelog](CHANGELOG.md)**

**Share contracts, `.env` files, stack traces, PDFs, DOCX, XLSX, and screenshots with ChatGPT, Claude, or Gemini — without leaking a single secret, IBAN, TCKN, VKN, credit card, or company name. Reversible masking (`0.16 ms`), Live OpenAI-Compatible Privacy Proxy, SQLite WAL + FTS5 Audit Log, PBKDF2-encrypted local vaults, Clipboard Guard, Git Pre-Commit Hook, and Studio 2.0 Web UI — `0 MB VRAM`, zero core dependencies.**

[![Official Website](https://img.shields.io/badge/🌐_Official_Website-cloakvault.andacbasaran.com-10B981?style=for-the-badge)](https://cloakvault.andacbasaran.com)
[![Windows Download](https://img.shields.io/badge/⬇️_Windows_x64-CloakVault.exe_(v2.0.0)-2563EB?style=for-the-badge&logo=windows&logoColor=white)](https://cloakvault.andacbasaran.com/downloads/CloakVault.exe)
[![macOS Download](https://img.shields.io/badge/⬇️_macOS_Apple_Silicon-CloakVault--macOS.tar.gz_(v2.0.0)-18181B?style=for-the-badge&logo=apple&logoColor=white)](https://cloakvault.andacbasaran.com/downloads/CloakVault-macOS.tar.gz)
[![Linux Download](https://img.shields.io/badge/⬇️_Linux_x86__64-CloakVault--Linux.tar.gz_(v2.0.0)-E95420?style=for-the-badge&logo=linux&logoColor=white)](https://cloakvault.andacbasaran.com/downloads/CloakVault-Linux.tar.gz)
[![GitHub Releases](https://img.shields.io/badge/📦_All_Releases-Win_%2F_macOS_%2F_Linux_%2F_Wheel-0EA5E9?style=for-the-badge&logo=github&logoColor=white)](https://github.com/Andacbasaran/CloakVault/releases/latest)

[![CI](https://github.com/Andacbasaran/CloakVault/actions/workflows/ci.yml/badge.svg)](https://github.com/Andacbasaran/CloakVault/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Andacbasaran/CloakVault?style=flat-square&color=10B981)](https://github.com/Andacbasaran/CloakVault/releases/latest)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Core Deps](https://img.shields.io/badge/Core_Dependencies-0_(Pure_Stdlib)-10B981?style=flat-square)](#)
[![VRAM](https://img.shields.io/badge/GPU_/_VRAM-0_MB_(100%25_CPU)-10B981?style=flat-square)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B?style=flat-square)](LICENSE)

<br/>

[**✨ Why CloakVault?**](#-why-cloakvault-whats-new-in-v200) · [**🖥️ Studio 2.0 UI**](#️-studio-20-interface) · [**🏗️ Architecture**](#️-local-privacy-architecture) · [**⚖️ Comparison**](#️-how-it-compares) · [**⚡ Quick Start**](#-quick-start) · [**📊 Benchmarks**](#-performance-benchmarks)

</div>

---

## ✨ Why CloakVault? (What's New in v2.0.0)

**CloakVault** is an open-source, zero-dependency privacy shield built for developers, legal teams, founders, and security engineers who use AI every day but refuse to leak production secrets, customer PII, or hidden document metadata.

<table>
  <tr>
    <td width="50%">
      <b>🔁 Reversible AI Masking + Live LLM Proxy</b><br/>
      Mask prompts locally with deterministic placeholders (<code>[COMPANY_1]</code>, <code>[IBAN_1]</code>, <code>[OPENAI_KEY_1]</code>) or run <code>cloakvault proxy</code> so Cursor, Python SDK, and OpenAI-compatible clients automatically mask outgoing calls and restore replies in flight.
    </td>
    <td width="50%">
      <b>✅ Checksum-Verified &amp; Entropy Detectors (30+ Rules)</b><br/>
      Algorithmically validates <b>Credit Cards (Luhn)</b>, <b>IBANs (ISO 13616 MOD-97)</b>, <b>Turkish TCKN &amp; VKN</b>, JWTs, PEM Private Keys, DB URIs, OpenAI/Anthropic/AWS/GitHub/Stripe/Slack/Discord/Azure/PyPI/npm tokens, plus a <b>Shannon Entropy</b> fallback scanner.
    </td>
  </tr>
  <tr>
    <td width="50%">
      <b>📄 True Physical PDF, DOCX, XLSX &amp; EXIF Scrubbing</b><br/>
      Destroys underlying PDF text layers via PyMuPDF (not fake black boxes), redacts split XML runs in <code>.docx</code>/<code>.xlsx</code>, wipes hidden OOXML author/company metadata, and strips image EXIF/GPS tags.
    </td>
    <td width="50%">
      <b>🗄️ SQLite WAL + FTS5 Audit Log &amp; Encrypted Vaults</b><br/>
      Sub-millisecond Turkish diacritic-insensitive FTS5 search over local audit history, plus <b>PBKDF2-HMAC-SHA256 (200k iter)</b> authenticated CTR encrypted vaults with <code>0o600</code> permissions and TTL auto-expiry.
    </td>
  </tr>
  <tr>
    <td width="50%">
      <b>📋 Live Clipboard Guard &amp; Git Pre-Commit Hook</b><br/>
      Run <code>cloakvault clip --watch</code> to auto-mask copied secrets before pasting, or <code>cloakvault git-hook install</code> to block secret/PII leaks before every commit.
    </td>
    <td width="50%">
      <b>📊 Recursive Repo Scanner &amp; HTML Audit Reports</b><br/>
      Scan entire repositories with <code>.cloakvault.toml</code> rules and generate single-file, zero-CDN shareable <code>audit.html</code> risk reports (raw secrets are never written to reports).
    </td>
  </tr>
</table>

---

## 🖥️ Studio 2.0 Interface

<div align="center">
  <img src="assets/ui_preview.png" alt="CloakVault Studio 2.0 — Air-Gapped Local Web Studio" width="900" />
</div>

---

## 🏗️ Local Privacy Architecture

```mermaid
flowchart LR
    IN["📄 Prompt / PDF / DOCX / Clipboard / Repo"] --> ENG["🛡️ CloakVault Engine<br/>(0.16 ms · Luhn · MOD-97 · TCKN · Entropy)"]
    ENG --> SAFE["✅ Masked Output<br/>([COMPANY_1], [IBAN_1], [DB_URI_1])"]
    ENG -. "PBKDF2-HMAC-SHA256 (0o600)" .-> VAULT["🔐 ~/.cloakvault/vaults/"]
    ENG -. "WAL + Diacritic-Folded FTS5" .-> DB["🗄️ ~/.cloakvault/audit.db"]
    SAFE --> LLM["🤖 ChatGPT / Claude / Gemini<br/>(Direct or via cloakvault proxy)"]
    LLM --> REPLY["💬 AI Reply with Placeholders"]
    REPLY --> RESTORE["🔓 cloakvault restore / Proxy"]
    VAULT -.-> RESTORE
    RESTORE --> OUT["🎯 Real-Value Output (0 Leaks)"]
```

---

## ⚖️ How It Compares

| Feature | **CloakVault v2.0** | Microsoft Presidio | Gitleaks / TruffleHog | Adobe Acrobat Pro |
| --- | :---: | :---: | :---: | :---: |
| **Price / License** | **Free · MIT** | Free · MIT | Free / Paid | \$20+/mo |
| **Core Dependencies** | **0 (Pure Stdlib)** | Heavy (spaCy / Docker) | Go binary | Proprietary |
| **Reversible Mask & Restore for AI** | **✅ Yes (0.57 ms)** | ❌ No | ❌ No | ❌ No |
| **Live OpenAI-Compatible Privacy Proxy** | **✅ Yes** | ❌ No | ❌ No | ❌ No |
| **True PDF + DOCX + XLSX + EXIF Scrub** | **✅ Yes** | ❌ Text only | ❌ No | ✅ PDF only |
| **Turkish TCKN + VKN + IBAN MOD-97** | **✅ Checksum-verified** | ⚠️ Partial | ❌ No | ❌ No |
| **Clipboard Guard + Git Pre-Commit Hook** | **✅ Built-in** | ❌ No | ✅ Git only | ❌ No |
| **Air-Gapped Local Web Studio + FTS5 Audit** | **✅ Built-in** | ❌ No | ❌ No | ❌ Cloud-tied |

---

## ⚡ Quick Start

```bash
# 1. Install pure-Python core (0 external dependencies)
pip install cloakvault

# 2. Or full installation (adds physical PDF redaction + JPEG/WebP EXIF scrubbing)
pip install "cloakvault[full]"

# 3. Launch Studio 2.0 Local Web UI (100% air-gapped on 127.0.0.1)
cloakvault ui

# 4. Mask a contract/log & restore AI reply
cloakvault redact incident.log -o incident.safe.log --entity "Acme Corp:COMPANY"
cloakvault restore ai_reply.md --session <SESSION_ID> -o final_reply.md

# 5. Live OpenAI-compatible AI Privacy Proxy
cloakvault proxy --upstream https://api.openai.com --port 8788

# 6. Live Clipboard Guard & Git Pre-Commit Secret Blocker
cloakvault clip --watch
cloakvault git-hook install

# 7. Scan repo & generate shareable HTML Audit Report
cloakvault scan . --report audit.html --fail-on-findings
```

---

## 📊 Performance Benchmarks

Reproducible on your machine via `python scripts/benchmark.py` (`0 MB VRAM`, pure Python stdlib core):

<div align="center">
  <img src="assets/benchmark_chart.png" alt="CloakVault v2.0 Performance Benchmarks" width="880" />
</div>

| Benchmark | Measured Result |
| --- | --- |
| Single prompt reversible mask (P50 / P95) | **0.165 ms** / 0.217 ms |
| Restore 1,800 placeholders in 61.5 KB document (P50) | **0.571 ms** |
| PBKDF2-HMAC-SHA256 (200,000 iter) vault encrypt / decrypt | **47.8 ms** / 47.3 ms |
| 61.5 KB document full scan + mask (1,800 findings, P50) | **88.7 ms** |
| Outbound network calls (default air-gapped mode) | **0** |

---

## 📄 License
MIT License — see [LICENSE](LICENSE).
