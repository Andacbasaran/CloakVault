"""Recursive directory scanning and self-contained HTML Audit Report generator."""

from __future__ import annotations

import html
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

from .config import DEFAULT_IGNORE_DIRS
from .detectors import Detection
from .engine import RedactionEngine, _partial_mask

_BINARY_SKIP_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".bmp",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".7z",
    ".rar",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".dmg",
    ".whl",
    ".pyc",
    ".wasm",
    ".mp3",
    ".mp4",
    ".wav",
    ".m4b",
    ".mov",
    ".ttf",
    ".woff",
    ".woff2",
    ".sqlite",
    ".db",
}


@dataclass
class FileFinding:
    """One detection mapped to a file path and 1-based line number."""

    file_path: str
    line_number: int
    entity_type: str
    category: str
    masked_preview: str
    confidence: float


def _is_probably_binary(path: Path) -> bool:
    if path.suffix.lower() in _BINARY_SKIP_EXTENSIONS:
        return True
    try:
        with path.open("rb") as fh:
            chunk = fh.read(2048)
        return b"\x00" in chunk
    except OSError:
        return True


def _line_for_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def scan_path(
    target: Path,
    engine: RedactionEngine,
    ignore_paths: Optional[set[str]] = None,
    max_file_bytes: int = 5 * 1024 * 1024,
) -> tuple[int, list[FileFinding]]:
    """Scan a single file or recursively scan a directory.

    Returns `(files_scanned, list_of_findings)`.
    """
    ignores = ignore_paths if ignore_paths is not None else set(DEFAULT_IGNORE_DIRS)
    files_to_scan: list[Path] = []

    if target.is_file():
        files_to_scan.append(target)
    elif target.is_dir():
        for path in sorted(target.rglob("*")):
            if not path.is_file():
                continue
            rel_parts = path.relative_to(target).parts
            if any(part in ignores for part in rel_parts):
                continue
            try:
                if path.stat().st_size > max_file_bytes:
                    continue
            except OSError:
                continue
            if _is_probably_binary(path):
                continue
            files_to_scan.append(path)
    else:
        raise FileNotFoundError(f"Path not found: {target}")

    findings: list[FileFinding] = []
    for fpath in files_to_scan:
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        detections: list[Detection] = engine.scan(text)
        display_path = str(fpath.relative_to(target)) if target.is_dir() else str(fpath)
        for det in detections:
            findings.append(
                FileFinding(
                    file_path=display_path,
                    line_number=_line_for_offset(text, det.start),
                    entity_type=det.entity_type,
                    category=det.category,
                    masked_preview=_partial_mask(det.value),
                    confidence=det.confidence,
                )
            )
    return len(files_to_scan), findings


def render_html_audit_report(
    source_label: str,
    files_scanned: int,
    findings: Iterable[FileFinding],
    masked_preview: Optional[str] = None,
) -> str:
    """Render a zero-dependency, shareable HTML security audit report (never includes raw secrets)."""
    items = list(findings)
    by_cat: dict[str, int] = {}
    by_type: dict[str, int] = {}
    for f in items:
        by_cat[f.category] = by_cat.get(f.category, 0) + 1
        by_type[f.entity_type] = by_type.get(f.entity_type, 0) + 1

    risk_level = "LOW"
    risk_color = "#10b981"
    if by_cat.get("SECRET", 0) > 0:
        risk_level = "CRITICAL"
        risk_color = "#ef4444"
    elif by_cat.get("FINANCIAL", 0) > 0 or by_cat.get("PII", 0) > 0:
        risk_level = "HIGH"
        risk_color = "#f59e0b"
    elif len(items) > 0:
        risk_level = "MEDIUM"
        risk_color = "#38bdf8"

    rows_html = []
    for f in items:
        rows_html.append(
            "<tr>"
            f"<td><code>{html.escape(f.file_path)}</code></td>"
            f"<td>{f.line_number}</td>"
            f"<td><span class='badge'>{html.escape(f.category)}</span></td>"
            f"<td><code>{html.escape(f.entity_type)}</code></td>"
            f"<td><code>{html.escape(f.masked_preview)}</code></td>"
            f"<td>{int(f.confidence * 100)}%</td>"
            "</tr>"
        )
    if not rows_html:
        rows_html.append("<tr><td colspan='6' style='color:#8b9bb4;'>No sensitive entities detected.</td></tr>")

    summary_pills = "".join(
        f"<span class='pill'>{html.escape(k)}: <strong>{v}</strong></span>"
        for k, v in sorted(by_type.items())
    )
    preview_section = ""
    if masked_preview is not None:
        preview_section = (
            "<section class='card'>"
            "<h2>Masked Output Preview</h2>"
            f"<pre>{html.escape(masked_preview[:12000])}</pre>"
            "</section>"
        )

    generated_at = time.strftime("%Y-%m-%d %H:%M:%S %Z")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>CloakVault Audit Report — {html.escape(source_label)}</title>
  <style>
    body {{ margin:0; background:#0b0f14; color:#e6edf3; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; padding:28px 20px; }}
    .wrap {{ max-width:1040px; margin:0 auto; }}
    .top {{ display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:20px; }}
    .risk {{ padding:6px 14px; border-radius:999px; font-weight:800; font-size:0.84rem; background:{risk_color}22; color:{risk_color}; border:1px solid {risk_color}66; }}
    .cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:12px; margin-bottom:18px; }}
    .stat {{ background:#121821; border:1px solid #243042; border-radius:12px; padding:14px 16px; }}
    .stat .label {{ color:#8b9bb4; font-size:0.8rem; }}
    .stat .val {{ font-size:1.5rem; font-weight:800; margin-top:4px; }}
    .card {{ background:#121821; border:1px solid #243042; border-radius:12px; padding:16px; margin-bottom:18px; }}
    h1 {{ margin:0; font-size:1.35rem; }}
    h2 {{ margin:0 0 12px; font-size:1rem; }}
    .pills {{ display:flex; flex-wrap:wrap; gap:8px; margin-bottom:14px; }}
    .pill {{ background:#18212d; border:1px solid #243042; border-radius:6px; padding:4px 10px; font-size:0.8rem; }}
    table {{ width:100%; border-collapse:collapse; font-size:0.86rem; }}
    th, td {{ text-align:left; padding:9px 10px; border-bottom:1px solid #243042; }}
    th {{ color:#8b9bb4; }}
    code {{ font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:0.82rem; }}
    .badge {{ padding:2px 8px; border-radius:999px; font-size:0.74rem; background:#18212d; border:1px solid #2c3a4f; }}
    pre {{ background:#080c11; border:1px solid #243042; border-radius:8px; padding:14px; overflow-x:auto; font-size:0.82rem; }}
    .meta {{ color:#8b9bb4; font-size:0.82rem; margin-top:4px; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="top">
      <div>
        <h1>🛡️ CloakVault Privacy &amp; Secret Audit Report</h1>
        <div class="meta">Target: <code>{html.escape(source_label)}</code> · Generated: {html.escape(generated_at)} · Raw secrets omitted</div>
      </div>
      <span class="risk">RISK: {risk_level}</span>
    </div>
    <div class="cards">
      <div class="stat"><div class="label">Files Scanned</div><div class="val">{files_scanned}</div></div>
      <div class="stat"><div class="label">Total Findings</div><div class="val">{len(items)}</div></div>
      <div class="stat"><div class="label">Secrets</div><div class="val">{by_cat.get("SECRET", 0)}</div></div>
      <div class="stat"><div class="label">PII &amp; Financial</div><div class="val">{by_cat.get("PII", 0) + by_cat.get("FINANCIAL", 0)}</div></div>
    </div>
    <section class="card">
      <h2>Findings Breakdown</h2>
      <div class="pills">{summary_pills or "<span class='meta'>Clean scan — 0 findings.</span>"}</div>
      <table>
        <thead><tr><th>File</th><th>Line</th><th>Category</th><th>Type</th><th>Masked Preview</th><th>Confidence</th></tr></thead>
        <tbody>{"".join(rows_html)}</tbody>
      </table>
    </section>
    {preview_section}
  </div>
</body>
</html>
"""
