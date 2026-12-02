"""Generate high-resolution visual assets (app_icon.png/.ico, ui_preview.png, benchmark_chart.png)."""

from __future__ import annotations

import json
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "assets"


def _load_font(size: int, bold: bool = False, mono: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = []
    if mono:
        candidates = [
            "/System/Library/Fonts/Menlo.ttc",
            "/System/Library/Fonts/SFNSMono.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        ]
    elif bold:
        candidates = [
            "/System/Library/Fonts/SFNS.ttf",
            "/System/Library/Fonts/Helvetica.ttc",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        ]
    else:
        candidates = [
            "/System/Library/Fonts/SFNS.ttf",
            "/System/Library/Fonts/Helvetica.ttc",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        ]
    for p in candidates:
        if Path(p).exists():
            try:
                return ImageFont.truetype(p, size)
            except Exception:
                continue
    return ImageFont.load_default()


def generate_icons() -> None:
    """Render logo.svg to app_icon.png (512x512) and multi-size app_icon.ico."""
    svg_path = ASSETS / "logo.svg"
    png_path = ASSETS / "app_icon.png"
    ico_path = ASSETS / "app_icon.ico"

    try:
        import cairosvg  # type: ignore

        cairosvg.svg2png(url=str(svg_path), write_to=str(png_path), output_width=512, output_height=512)
    except Exception:
        img = Image.new("RGBA", (512, 512), (11, 15, 20, 255))
        draw = ImageDraw.Draw(img)
        draw.rounded_rectangle((24, 24, 488, 488), radius=96, fill=(11, 15, 20, 255), outline=(16, 185, 129, 255), width=14)
        draw.polygon([(256, 72), (408, 132), (408, 252), (256, 440), (104, 252), (104, 132)], fill=(16, 185, 129, 45), outline=(16, 185, 129, 255), width=14)
        img.save(png_path)

    with Image.open(png_path) as icon_img:
        icon_img.save(ico_path, format="ICO", sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])


def generate_ui_preview() -> None:
    """Render a crisp 1440x860 dark-mode Studio 2.0 UI showcase screenshot."""
    w, h = 1440, 860
    img = Image.new("RGB", (w, h), (8, 11, 16))
    d = ImageDraw.Draw(img)

    f_title = _load_font(22, bold=True)
    f_h2 = _load_font(17, bold=True)
    f_small = _load_font(13)
    f_mono = _load_font(14, mono=True)

    # Top macOS-like window chrome + header
    d.rectangle((0, 0, w, 66), fill=(17, 22, 32))
    d.line((0, 66, w, 66), fill=(35, 48, 68), width=1)
    for idx, col in enumerate([(239, 68, 68), (245, 158, 11), (16, 185, 129)]):
        d.ellipse((22 + idx * 22, 25, 36 + idx * 22, 39), fill=col)
    d.text((108, 20), "CloakVault Studio 2.0", fill=(237, 242, 247), font=f_title)
    d.rounded_rectangle((358, 18, 645, 48), radius=15, fill=(12, 46, 36), outline=(16, 185, 129), width=1)
    d.text((374, 24), "AIR-GAPPED  |  0 MB VRAM  |  127.0.0.1", fill=(16, 185, 129), font=f_small)

    # Tabs
    tabs = [("AI Shield", True), ("Docs & EXIF", False), ("Audit (FTS5)", False), ("Vaults", False), ("AI Proxy", False)]
    tx = 810
    for name, active in tabs:
        tw = 112
        d.rounded_rectangle(
            (tx, 16, tx + tw, 50),
            radius=8,
            fill=(16, 56, 44) if active else (23, 32, 46),
            outline=(16, 185, 129) if active else (35, 48, 68),
            width=1,
        )
        d.text((tx + 14, 24), name, fill=(237, 242, 247) if active else (139, 156, 181), font=f_small)
        tx += tw + 10

    # Controls bar
    d.rounded_rectangle((32, 86, w - 32, 140), radius=12, fill=(17, 22, 32), outline=(35, 48, 68), width=1)
    d.rounded_rectangle((48, 97, 360, 129), radius=8, fill=(8, 11, 16), outline=(35, 48, 68), width=1)
    d.text((62, 105), "Mode: Reversible (ChatGPT / Claude)", fill=(237, 242, 247), font=f_small)
    chips = ["Secrets", "Financial", "PII", "Network", "Custom"]
    cx = 382
    for ch in chips:
        d.rounded_rectangle((cx, 99, cx + 92, 127), radius=14, fill=(23, 32, 46), outline=(16, 185, 129), width=1)
        d.text((cx + 16, 105), f"[x] {ch}", fill=(203, 213, 225), font=f_small)
        cx += 102
    d.rounded_rectangle((w - 220, 96, w - 48, 130), radius=8, fill=(16, 185, 129))
    d.text((w - 196, 104), "Mask / Redact", fill=(4, 19, 13), font=f_h2)

    # Left card: Sensitive Input
    d.rounded_rectangle((32, 158, 708, 560), radius=14, fill=(17, 22, 32), outline=(35, 48, 68), width=1)
    d.text((52, 174), "1. Original Sensitive Text / Contract / Log", fill=(237, 242, 247), font=f_h2)
    d.text((540, 176), "Never leaves 127.0.0.1", fill=(139, 156, 181), font=f_small)
    d.rounded_rectangle((50, 208, 690, 540), radius=10, fill=(8, 11, 16), outline=(35, 48, 68), width=1)

    orig_lines = [
        "Customer: Acme Corp (ahmet.yilmaz@acmecorp.example)",
        "Phone: +90 532 555 44 33  |  TCKN: 10000000146",
        "IBAN: TR33 0006 1005 1978 6457 8413 26",
        "DATABASE_URL=postgres://admin:S3cr3tP@ss@10.24.18.9:5432/db",
        "OPENAI_API_KEY=sk-proj-abc1234567890XYZ9876543210abcdef",
        "Card: 4532 0151 1283 0366",
        "",
        "Please analyze this incident and draft a reply for Acme Corp.",
    ]
    y = 226
    for line in orig_lines:
        d.text((66, y), line, fill=(226, 232, 240), font=f_mono)
        y += 32

    # Right card: Safe AI Output
    d.rounded_rectangle((732, 158, w - 32, 560), radius=14, fill=(17, 22, 32), outline=(16, 185, 129), width=1)
    d.text((752, 174), "2. Safe AI-Ready Output (Zero Leaks)", fill=(16, 185, 129), font=f_h2)
    d.rounded_rectangle((750, 208, w - 50, 486), radius=10, fill=(8, 11, 16), outline=(35, 48, 68), width=1)

    masked_lines = [
        "Customer: [COMPANY_1] ([EMAIL_1])",
        "Phone: [PHONE_1]  |  TCKN: [TCKN_1]",
        "IBAN: [IBAN_1]",
        "DATABASE_URL=[DB_URI_1]",
        "OPENAI_API_KEY=[OPENAI_KEY_1]",
        "Card: [CREDIT_CARD_1]",
        "",
        "Please analyze this incident and draft a reply for [COMPANY_1].",
    ]
    y = 226
    for line in masked_lines:
        d.text((766, y), line, fill=(110, 231, 183), font=f_mono)
        y += 32

    # Detection pills
    pills = [
        ("8 findings · 0.14 ms", (16, 185, 129)),
        ("COMPANY: 2", (56, 189, 248)),
        ("IBAN: 1", (245, 158, 11)),
        ("TCKN: 1", (245, 158, 11)),
        ("OPENAI_KEY: 1", (239, 68, 68)),
        ("DB_URI: 1", (239, 68, 68)),
    ]
    px = 750
    for label, col in pills:
        pw = len(label) * 8 + 20
        d.rounded_rectangle((px, 504, px + pw, 534), radius=6, fill=(23, 32, 46), outline=col, width=1)
        d.text((px + 10, 511), label, fill=col, font=f_small)
        px += pw + 8

    # Bottom card: Restore AI Reply
    d.rounded_rectangle((32, 580, w - 32, 830), radius=14, fill=(17, 22, 32), outline=(35, 48, 68), width=1)
    d.text((52, 598), "3. Restore AI Reply Back to Real Values  (Session: cv_20261202_092500_a8f12c · PBKDF2-HMAC-SHA256)", fill=(237, 242, 247), font=f_h2)
    d.rounded_rectangle((50, 636, 700, 808), radius=10, fill=(8, 11, 16), outline=(35, 48, 68), width=1)
    d.text((66, 654), "AI Reply (Masked):", fill=(139, 156, 181), font=f_small)
    d.text((66, 682), "Dear [COMPANY_1] team,", fill=(147, 197, 253), font=f_mono)
    d.text((66, 712), "Please rotate [OPENAI_KEY_1] and verify transfer", fill=(147, 197, 253), font=f_mono)
    d.text((66, 742), "to [IBAN_1]. Contact [EMAIL_1] once resolved.", fill=(147, 197, 253), font=f_mono)

    d.rounded_rectangle((732, 636, w - 50, 808), radius=10, fill=(8, 11, 16), outline=(16, 185, 129), width=1)
    d.text((748, 654), "Restored Output (0.56 ms · 4 placeholders restored):", fill=(16, 185, 129), font=f_small)
    d.text((748, 682), "Dear Acme Corp team,", fill=(237, 242, 247), font=f_mono)
    d.text((748, 712), "Please rotate sk-proj-abc123456... and verify transfer", fill=(237, 242, 247), font=f_mono)
    d.text((748, 742), "to TR33 0006 1005 1978 6457 8413 26. Contact ahmet.yilmaz@...", fill=(237, 242, 247), font=f_mono)

    img.save(ASSETS / "ui_preview.png")


def generate_benchmark_chart() -> None:
    """Render benchmark_chart.png from benchmark_results.json."""
    bench_path = ROOT / "benchmark_results.json"
    data = json.loads(bench_path.read_text(encoding="utf-8"))

    w, h = 1280, 560
    img = Image.new("RGB", (w, h), (10, 14, 20))
    d = ImageDraw.Draw(img)

    f_title = _load_font(26, bold=True)
    f_sub = _load_font(15)
    f_label = _load_font(17, bold=True)
    f_val = _load_font(17, mono=True)

    d.text((48, 34), "CloakVault v2.0 — Pure-Stdlib CPU Performance Benchmarks", fill=(237, 242, 247), font=f_title)
    d.text(
        (48, 72),
        f"Platform: {data.get('platform', 'Apple Silicon')}  |  Python {data.get('python', '3.13')}  |  0 MB VRAM · 0 External Core Dependencies",
        fill=(139, 156, 181),
        font=f_sub,
    )

    bars = [
        ("Single Prompt Reversible Mask (P50)", float(data.get("prompt_mask_p50_ms", 0.14)), (16, 185, 129)),
        ("Single Prompt Reversible Mask (P95)", float(data.get("prompt_mask_p95_ms", 0.19)), (52, 211, 153)),
        ("Restore 1,800 Placeholders in 61.5 KB Doc", float(data.get("restore_p50_ms", 0.56)), (56, 189, 248)),
        ("PBKDF2-HMAC-SHA256 Vault Encrypt (200k iter)", float(data.get("vault_encrypt_ms", 46.8)), (245, 158, 11)),
        ("61.5 KB Doc Full Scan + Mask (1,800 findings)", float(data.get("large_doc_mask_p50_ms", 84.0)), (168, 85, 247)),
    ]

    max_val = max(v for _, v, _ in bars) or 1.0
    y = 132
    bar_x = 470
    max_bar_w = 640
    for label, val, col in bars:
        d.text((48, y + 12), label, fill=(226, 232, 240), font=f_label)
        d.rounded_rectangle((bar_x, y + 6, bar_x + max_bar_w, y + 46), radius=8, fill=(20, 27, 38))
        fill_w = max(18, int((val / max_val) * max_bar_w))
        d.rounded_rectangle((bar_x, y + 6, bar_x + fill_w, y + 46), radius=8, fill=col)
        d.text((bar_x + max_bar_w + 18, y + 13), f"{val:.3f} ms" if val < 1 else f"{val:.2f} ms", fill=col, font=f_val)
        y += 76

    d.line((48, h - 54, w - 48, h - 54), fill=(35, 48, 68), width=1)
    d.text((48, h - 38), "Reproducible via: python scripts/benchmark.py   ·   cloakvault.andacbasaran.com", fill=(139, 156, 181), font=f_sub)
    img.save(ASSETS / "benchmark_chart.png")


if __name__ == "__main__":
    ASSETS.mkdir(parents=True, exist_ok=True)
    generate_icons()
    generate_ui_preview()
    generate_benchmark_chart()
    print("Generated app_icon.png, app_icon.ico, ui_preview.png, and benchmark_chart.png in assets/.")
