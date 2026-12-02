<div align="center">

<img src="assets/app_icon.png" alt="CloakVault Logo" width="96" height="96" />

# 🛡️ CloakVault v2.0 — %100 Yerel AI Gizlilik Kalkanı, Canlı LLM Proxy ve Gerçek Belge Redaksiyon Stüdyosu

**🇹🇷 Türkçe (Aktif)** · **🇬🇧 [English README](README.md)** · **[💻 Uyumluluk Matrisi](COMPATIBILITY.md)** · **[🤝 Katkı](CONTRIBUTING.md)** · **[🛡️ Güvenlik](SECURITY.md)** · **[📜 Değişiklik Geçmişi](CHANGELOG.md)**

**Sözleşmeleri, `.env` dosyalarını, logları, PDF, DOCX, XLSX belgelerini ve ekran görüntülerini tek bir şifre, IBAN, TCKN, VKN, kredi kartı veya şirket adı sızdırmadan ChatGPT, Claude veya Gemini ile paylaşın. Tersine çevrilebilir maskeleme (`0.16 ms`), Canlı OpenAI-Uyumlu Gizlilik Proxy'si, SQLite WAL + FTS5 Denetim Günlüğü, PBKDF2 şifreli kasalar, Canlı Pano Koruması, Git Pre-Commit Kancası ve Studio 2.0 Web Arayüzü — `0 MB VRAM`, sıfır çekirdek bağımlılığı.**

[![Resmi Web Sitesi](https://img.shields.io/badge/🌐_Resmi_Site-cloakvault.andacbasaran.com-10B981?style=for-the-badge)](https://cloakvault.andacbasaran.com)
[![Windows İndir](https://img.shields.io/badge/⬇️_Windows_x64-CloakVault.exe_(v2.0.0)-2563EB?style=for-the-badge&logo=windows&logoColor=white)](https://cloakvault.andacbasaran.com/downloads/CloakVault.exe)
[![macOS İndir](https://img.shields.io/badge/⬇️_macOS_Apple_Silicon-CloakVault--macOS.tar.gz_(v2.0.0)-18181B?style=for-the-badge&logo=apple&logoColor=white)](https://cloakvault.andacbasaran.com/downloads/CloakVault-macOS.tar.gz)
[![Linux İndir](https://img.shields.io/badge/⬇️_Linux_x86__64-CloakVault--Linux.tar.gz_(v2.0.0)-E95420?style=for-the-badge&logo=linux&logoColor=white)](https://cloakvault.andacbasaran.com/downloads/CloakVault-Linux.tar.gz)

</div>

---

## 🖥️ Studio 2.0 Arayüzü

<div align="center">
  <img src="assets/ui_preview.png" alt="CloakVault Studio 2.0 Arayüzü" width="900" />
</div>

---

## ✨ Neden CloakVault v2.0?

- **🔁 Tersine Çevrilebilir Maskeleme + Canlı AI Proxy:** `cloakvault proxy --upstream https://api.openai.com` ile Cursor, Python SDK veya herhangi bir OpenAI-uyumlu araçtan çıkan tüm istekleri havada maskeler, AI cevabını gerçek değerlere havada geri çevirir.
- **✅ Algoritmik Doğrulamalı 30+ Dedektör:** **Luhn** (kredi kartı), **ISO 13616 MOD-97** (IBAN), **11 haneli TCKN**, **10 haneli Türk VKN**, JWT, PEM Private Key, DB URI, OpenAI/Anthropic/AWS/GitHub/Stripe/Slack/Discord/Azure/PyPI/npm anahtarları ve **Shannon Entropi** tarayıcı.
- **📄 Gerçek PDF, DOCX, XLSX & EXIF Temizliği:** PyMuPDF ile PDF metin katmanını fiziksel olarak siler, DOCX/XLSX yazar/şirket metadata'sını ve görsellerdeki EXIF/GPS bilgilerini tamamen temizler.
- **🗄️ SQLite WAL + FTS5 Denetim Günlüğü:** Türkçe karakter duyarsız (`calisiyor` → `çalışıyor`) milisaniye altı tam metin arama ve JSON dışa aktarım.
- **📋 Canlı Pano Koruması & Git Pre-Commit Engelleyici:** `cloakvault clip --watch` ve `cloakvault git-hook install` ile sıfır sızıntı.

## 📊 Performans Kıyaslamaları

<div align="center">
  <img src="assets/benchmark_chart.png" alt="CloakVault v2.0 Performans Grafiği" width="880" />
</div>

## ⚡ Hızlı Başlangıç

```bash
pip install "cloakvault[full]"
cloakvault ui                                            # Studio 2.0 Web Arayüzü
cloakvault proxy --upstream https://api.openai.com       # Canlı AI Gizlilik Proxy'si
cloakvault clip --watch                                  # Canlı Pano Koruması
cloakvault git-hook install                              # Git Pre-Commit Engelleyici
cloakvault scan . --report audit.html --fail-on-findings # Repo Tarama + HTML Rapor
```

## 📄 Lisans
MIT Lisansı — bkz. [LICENSE](LICENSE).
