<div align="center">

<img src="assets/logo.svg" alt="CloakVault Logo" width="96" height="96" />

# 🛡️ CloakVault — %100 Yerel, Tersine Çevrilebilir AI Gizlilik Kalkanı ve Gerçek Belge Redaksiyon Aracı

**🇹🇷 Türkçe (Aktif)** · **🇬🇧 [English README](README.md)** · **[🛡️ Güvenlik](SECURITY.md)** · **[🤝 Katkı](CONTRIBUTING.md)** · **[📜 Değişiklik Geçmişi](CHANGELOG.md)**

**Sözleşmeleri, `.env` dosyalarını, logları, PDF, DOCX, XLSX belgelerini ve ekran görüntülerini tek bir şifre, IBAN, TCKN, kredi kartı veya şirket adı sızdırmadan ChatGPT, Claude veya Gemini ile paylaşın. Tersine çevrilebilir maskeleme (`0.14 ms`), şifreli yerel kasa, gerçek PDF/EXIF temizleyici, CLI ve %100 çevrimdışı Yerel Web Studio.**

[![Resmi Web Sitesi](https://img.shields.io/badge/🌐_Resmi_Site-cloakvault.andacbasaran.com-10B981?style=for-the-badge)](https://cloakvault.andacbasaran.com)
[![GitHub Sürümleri](https://img.shields.io/badge/📦_Sürümler-Win_%2F_macOS_%2F_Linux_%2F_Wheel-0EA5E9?style=for-the-badge&logo=github&logoColor=white)](https://github.com/Andacbasaran/CloakVault/releases/latest)

</div>

---

## ✨ Neden CloakVault?

Her gün geliştiriciler, avukatlar, analistler ve şirket çalışanları ChatGPT veya Claude'a log, sözleşme, fatura ya da yapılandırma dosyası yapıştırırken *"Acaba müşteri IBAN'ı, TCKN veya API anahtarı sızdırdım mı?"* endişesi yaşıyor. PDF üzerine siyah kutu çizildiğinde ise alttaki metin hâlâ kopyalanabiliyor ve EXIF/Yazar bilgileri dosyanın içinde kalıyor.

**CloakVault** bu iki sorunu da **%100 cihazınızda, sıfır bulut yüklemesiyle** çözer:

- **🔁 Tersine Çevrilebilir AI Maskeleme:** Hassas verileri tutarlı yer tutucularla (`[COMPANY_1]`, `[IBAN_1]`, `[TCKN_1]`, `[OPENAI_KEY_1]`) değiştirir. AI'dan gelen cevabı tek komutla (veya Web Studio'da tek tıkla) gerçek verilere geri çevirir.
- **✅ Algoritmik Doğrulama (Sıfıra Yakın Yanlış Pozitif):** Kredi kartlarını **Luhn**, IBAN'ları **ISO 13616 MOD-97**, **TC Kimlik Numaralarını (11 haneli resmi algoritma)** ve 15+ bulut/AI anahtar formatını (OpenAI, Anthropic, AWS, GitHub, Stripe, DB URI, PEM) doğrular.
- **📄 Gerçek Belge & EXIF Temizliği:** `.docx`, `.xlsx`, `.pdf` (PyMuPDF ile fiziksel metin silme) ve `.png/.jpg/.webp` görsellerdeki gizli yazar, şirket, GPS ve EXIF verilerini kalıcı olarak temizler.
- **🔐 Şifreli Yerel Kasa:** İsteğe bağlı parola koruması (`PBKDF2-HMAC-SHA256`, 200.000 iterasyon), `0o600` dosya izinleri ve otomatik TTL süresi.
- **🖥️ %100 Çevrimdışı Web Studio (`cloakvault ui`):** Yalnızca `127.0.0.1` üzerinde çalışan, sıfır harici CDN/font içeren modern sürükle-bırak arayüz.

## ⚡ Hızlı Başlangıç

```bash
# Kurulum
pip install cloakvault
# PDF ve JPEG/WebP tam desteği ile:
pip install "cloakvault[full]"

# Metin veya belgeyi AI için maskele
cloakvault redact sozlesme.docx -o sozlesme.guvenli.docx --entity "Acme A.Ş.:COMPANY"

# AI yanıtını gerçek verilere geri çevir
cloakvault restore ai_yaniti.txt --session <SESSION_ID> -o son_yanit.txt

# Yerel Web Studio arayüzünü aç
cloakvault ui

# Canlı Pano Koruması: Kopyaladığın hassas metni anında maskele
cloakvault clip --watch

# Tüm proje klasörünü tara ve paylaşılabilir HTML güvenlik raporu üret
cloakvault scan . --report audit.html --fail-on-findings

# Tek komutla Git pre-commit secret & PII engelleyici kur
cloakvault git-hook install
```

## 📄 Lisans
MIT Lisansı — bkz. [LICENSE](LICENSE).
