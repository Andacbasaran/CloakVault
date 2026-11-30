"""Document and image redaction + true metadata scrubbing handlers.

Supports:
- Text, code, logs, JSON, YAML, CSV, .env, HTML, Markdown (pure stdlib)
- DOCX & XLSX content redaction + docProps metadata stripping (pure stdlib ZIP/XML)
- PDF true destructive redaction (via PyMuPDF/fitz) & metadata stripping (via PyMuPDF or pypdf)
- Image EXIF/GPS/XMP/tEXt metadata inspection & stripping (via Pillow or pure-Python PNG scrubber)
"""

from __future__ import annotations

import io
import struct
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .engine import RedactionEngine, RedactionMode, RedactionResult
from .vault import SessionVault

TEXT_EXTENSIONS = {
    ".txt",
    ".md",
    ".markdown",
    ".log",
    ".csv",
    ".tsv",
    ".json",
    ".jsonl",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".env",
    ".xml",
    ".html",
    ".htm",
    ".sql",
    ".py",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".go",
    ".rs",
    ".java",
    ".c",
    ".cpp",
    ".h",
    ".sh",
    ".bash",
    ".zsh",
    ".tf",
    ".tfvars",
    ".properties",
}

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".tiff", ".bmp"}


@dataclass
class DocumentProcessReport:
    """Summary of redacting/scrubbing a file."""

    input_path: str
    output_path: str
    file_type: str
    mode: str
    detection_count: int
    summary_by_type: dict[str, int] = field(default_factory=dict)
    metadata_stripped: list[str] = field(default_factory=list)
    session_id: Optional[str] = None
    notes: list[str] = field(default_factory=list)


def _strip_ooxml_metadata(xml_bytes: bytes) -> tuple[bytes, list[str]]:
    """Blank sensitive properties in OOXML docProps/core.xml or app.xml."""
    stripped: list[str] = []
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return xml_bytes, stripped

    sensitive_tags = {
        "creator",
        "lastModifiedBy",
        "title",
        "subject",
        "description",
        "keywords",
        "category",
        "Company",
        "Manager",
        "Application",
    }
    for elem in root.iter():
        local_name = elem.tag.rsplit("}", 1)[-1]
        if local_name in sensitive_tags and elem.text and elem.text.strip():
            stripped.append(f"{local_name}={elem.text.strip()[:40]}")
            elem.text = ""
    return ET.tostring(root, encoding="utf-8", xml_declaration=True), stripped


def _redact_docx_xml_part(
    xml_bytes: bytes,
    engine: RedactionEngine,
    mode: RedactionMode,
    vault: Optional[SessionVault],
) -> tuple[bytes, list[RedactionResult]]:
    """Redact paragraph text inside a WordprocessingML XML part, handling split <w:t> runs."""
    results: list[RedactionResult] = []
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return xml_bytes, results

    w_ns = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    p_tag = f"{{{w_ns}}}p"
    t_tag = f"{{{w_ns}}}t"

    for paragraph in root.iter(p_tag):
        t_nodes = list(paragraph.iter(t_tag))
        if not t_nodes:
            continue
        combined = "".join(node.text or "" for node in t_nodes)
        if not combined.strip():
            continue
        res = engine.redact(combined, mode=mode, vault=vault)
        if res.detections:
            results.append(res)
            # Place redacted paragraph text in the first run and clear subsequent runs
            t_nodes[0].text = res.output_text
            t_nodes[0].set("{http://www.w3.org/XML/1998/namespace}space", "preserve")
            for extra in t_nodes[1:]:
                extra.text = ""

    return ET.tostring(root, encoding="utf-8", xml_declaration=True), results


def redact_docx_file(
    input_path: Path,
    output_path: Path,
    engine: RedactionEngine,
    mode: RedactionMode = RedactionMode.REVERSIBLE,
    vault: Optional[SessionVault] = None,
    strip_metadata: bool = True,
) -> DocumentProcessReport:
    """Redact text and strip hidden docProps metadata from a .docx file."""
    total_detections = 0
    summary: dict[str, int] = {}
    metadata_stripped: list[str] = []

    with zipfile.ZipFile(input_path, "r") as zin, zipfile.ZipFile(
        output_path, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename.startswith("word/") and item.filename.endswith(".xml"):
                base = Path(item.filename).name
                if base == "document.xml" or base.startswith(("header", "footer", "comments", "footnotes")):
                    data, results = _redact_docx_xml_part(data, engine, mode, vault)
                    for res in results:
                        total_detections += len(res.detections)
                        for k, v in res.summary_by_type.items():
                            summary[k] = summary.get(k, 0) + v
            elif strip_metadata and item.filename in ("docProps/core.xml", "docProps/app.xml"):
                data, stripped = _strip_ooxml_metadata(data)
                metadata_stripped.extend(stripped)
            zout.writestr(item, data)

    return DocumentProcessReport(
        input_path=str(input_path),
        output_path=str(output_path),
        file_type="docx",
        mode=mode.value,
        detection_count=total_detections,
        summary_by_type=summary,
        metadata_stripped=metadata_stripped,
        session_id=vault.session_id if vault else None,
    )


def redact_xlsx_file(
    input_path: Path,
    output_path: Path,
    engine: RedactionEngine,
    mode: RedactionMode = RedactionMode.REVERSIBLE,
    vault: Optional[SessionVault] = None,
    strip_metadata: bool = True,
) -> DocumentProcessReport:
    """Redact sharedStrings and inline text in a .xlsx workbook and strip metadata."""
    total_detections = 0
    summary: dict[str, int] = {}
    metadata_stripped: list[str] = []

    with zipfile.ZipFile(input_path, "r") as zin, zipfile.ZipFile(
        output_path, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "xl/sharedStrings.xml" or (
                item.filename.startswith("xl/worksheets/") and item.filename.endswith(".xml")
            ):
                try:
                    root = ET.fromstring(data)
                    changed = False
                    for elem in root.iter():
                        if elem.tag.rsplit("}", 1)[-1] == "t" and elem.text:
                            res = engine.redact(elem.text, mode=mode, vault=vault)
                            if res.detections:
                                elem.text = res.output_text
                                changed = True
                                total_detections += len(res.detections)
                                for k, v in res.summary_by_type.items():
                                    summary[k] = summary.get(k, 0) + v
                    if changed:
                        data = ET.tostring(root, encoding="utf-8", xml_declaration=True)
                except ET.ParseError:
                    pass
            elif strip_metadata and item.filename in ("docProps/core.xml", "docProps/app.xml"):
                data, stripped = _strip_ooxml_metadata(data)
                metadata_stripped.extend(stripped)
            zout.writestr(item, data)

    return DocumentProcessReport(
        input_path=str(input_path),
        output_path=str(output_path),
        file_type="xlsx",
        mode=mode.value,
        detection_count=total_detections,
        summary_by_type=summary,
        metadata_stripped=metadata_stripped,
        session_id=vault.session_id if vault else None,
    )


def redact_pdf_file(
    input_path: Path,
    output_path: Path,
    engine: RedactionEngine,
    mode: RedactionMode = RedactionMode.DESTRUCTIVE,
    vault: Optional[SessionVault] = None,
    strip_metadata: bool = True,
) -> DocumentProcessReport:
    """Physically redact sensitive text and strip metadata from a PDF file.

    Uses PyMuPDF (`fitz`) when installed for true coordinate-level redaction
    (removing underlying text objects permanently). Falls back to `pypdf` for
    metadata scrubbing + redacted text sidecar extraction.
    """
    summary: dict[str, int] = {}
    metadata_stripped: list[str] = []
    notes: list[str] = []
    total_detections = 0

    try:
        import fitz  # type: ignore

        doc = fitz.open(str(input_path))
        if strip_metadata and doc.metadata:
            for k, v in doc.metadata.items():
                if v:
                    metadata_stripped.append(f"{k}={str(v)[:40]}")
            doc.set_metadata({})
            try:
                doc.del_xml_metadata()
            except Exception:
                pass

        for page in doc:
            page_text = page.get_text("text")
            detections = engine.scan(page_text)
            seen_values: set[str] = set()
            for det in detections:
                total_detections += 1
                summary[det.entity_type] = summary.get(det.entity_type, 0) + 1
                if det.value in seen_values:
                    continue
                seen_values.add(det.value)
                replacement_label = ""
                if mode == RedactionMode.REVERSIBLE and vault is not None:
                    replacement_label = vault.get_or_create_placeholder(det.entity_type, det.value)
                for rect in page.search_for(det.value):
                    page.add_redact_annot(
                        rect,
                        text=replacement_label,
                        fill=(0.06, 0.07, 0.09),
                        text_color=(0.95, 0.96, 0.98),
                    )
            page.apply_redactions()

        doc.save(str(output_path), garbage=4, deflate=True, clean=True)
        doc.close()
        notes.append("Applied true PyMuPDF physical redactions (underlying text permanently removed).")
        return DocumentProcessReport(
            input_path=str(input_path),
            output_path=str(output_path),
            file_type="pdf",
            mode=mode.value,
            detection_count=total_detections,
            summary_by_type=summary,
            metadata_stripped=metadata_stripped,
            session_id=vault.session_id if vault else None,
            notes=notes,
        )
    except ImportError:
        pass

    # Fallback: pypdf metadata scrub + redacted text export
    try:
        from pypdf import PdfReader, PdfWriter  # type: ignore

        reader = PdfReader(str(input_path))
        writer = PdfWriter()
        extracted_pages: list[str] = []
        for page in reader.pages:
            writer.add_page(page)
            extracted_pages.append(page.extract_text() or "")

        if strip_metadata and reader.metadata:
            for k, v in reader.metadata.items():
                if v:
                    metadata_stripped.append(f"{k}={str(v)[:40]}")
            writer.add_metadata({})

        full_text = "\n\n".join(extracted_pages)
        res = engine.redact(full_text, mode=mode, vault=vault)
        total_detections = len(res.detections)
        summary = res.summary_by_type

        if output_path.suffix.lower() == ".txt":
            output_path.write_text(res.output_text, encoding="utf-8")
        else:
            with output_path.open("wb") as fh:
                writer.write(fh)
            sidecar = output_path.with_suffix(".redacted.txt")
            sidecar.write_text(res.output_text, encoding="utf-8")
            notes.append(
                f"PyMuPDF not installed: scrubbed PDF metadata and wrote redacted text to {sidecar.name}. "
                "Install `pip install cloakvault[pdf]` for in-place physical PDF redaction."
            )

        return DocumentProcessReport(
            input_path=str(input_path),
            output_path=str(output_path),
            file_type="pdf",
            mode=mode.value,
            detection_count=total_detections,
            summary_by_type=summary,
            metadata_stripped=metadata_stripped,
            session_id=vault.session_id if vault else None,
            notes=notes,
        )
    except ImportError as exc:
        raise RuntimeError(
            "PDF processing requires `pymupdf` or `pypdf`. Install with: pip install \"cloakvault[pdf]\""
        ) from exc


def _scrub_png_pure_python(raw: bytes) -> tuple[bytes, list[str]]:
    """Strip non-essential metadata chunks (tEXt, zTXt, iTXt, eXIf, tIME) from PNG bytes."""
    png_sig = b"\x89PNG\r\n\x1a\n"
    if not raw.startswith(png_sig):
        raise ValueError("Not a valid PNG file.")
    out = bytearray(png_sig)
    stripped: list[str] = []
    pos = 8
    drop_types = {b"tEXt", b"zTXt", b"iTXt", b"eXIf", b"tIME"}
    while pos + 8 <= len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        chunk_type = raw[pos + 4 : pos + 8]
        chunk_end = pos + 12 + length
        if chunk_end > len(raw):
            break
        if chunk_type in drop_types:
            stripped.append(f"PNG:{chunk_type.decode('ascii', errors='replace')}")
        else:
            out.extend(raw[pos:chunk_end])
        pos = chunk_end
        if chunk_type == b"IEND":
            break
    return bytes(out), stripped


def scrub_image_metadata(input_path: Path, output_path: Path) -> DocumentProcessReport:
    """Remove EXIF, GPS, XMP, camera info, and text chunks from an image."""
    stripped: list[str] = []
    try:
        from PIL import ExifTags, Image  # type: ignore

        with Image.open(input_path) as img:
            exif = img.getexif()
            if exif:
                for tag_id, val in exif.items():
                    tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                    stripped.append(f"EXIF:{tag_name}={str(val)[:32]}")
            for key, val in img.info.items():
                if key.lower() in ("exif", "xmp", "icc_profile", "comment", "parameters", "software", "author"):
                    stripped.append(f"INFO:{key}")

            # Recreate clean image from raw pixel data only
            clean = Image.new(img.mode, img.size)
            pixel_getter = getattr(img, "get_flattened_data", img.getdata)
            clean.putdata(list(pixel_getter()))
            fmt = img.format or output_path.suffix.lstrip(".").upper()
            if fmt == "JPG":
                fmt = "JPEG"
            save_kwargs = {"quality": 95} if fmt == "JPEG" else {}
            clean.save(output_path, format=fmt, **save_kwargs)
    except ImportError:
        if input_path.suffix.lower() == ".png":
            cleaned, stripped = _scrub_png_pure_python(input_path.read_bytes())
            output_path.write_bytes(cleaned)
        else:
            raise RuntimeError(
                "Scrubbing JPEG/WebP images requires Pillow. Install with: pip install \"cloakvault[images]\""
            )

    return DocumentProcessReport(
        input_path=str(input_path),
        output_path=str(output_path),
        file_type=input_path.suffix.lstrip(".").lower() or "image",
        mode="metadata_scrub",
        detection_count=len(stripped),
        summary_by_type={"METADATA": len(stripped)} if stripped else {},
        metadata_stripped=stripped,
    )


def redact_file(
    input_path: Path,
    output_path: Path,
    engine: RedactionEngine,
    mode: RedactionMode = RedactionMode.REVERSIBLE,
    vault: Optional[SessionVault] = None,
    strip_metadata: bool = True,
) -> DocumentProcessReport:
    """Auto-detect file format and apply the appropriate redaction/scrubbing pipeline."""
    suffix = input_path.suffix.lower()
    if suffix == ".docx":
        return redact_docx_file(input_path, output_path, engine, mode=mode, vault=vault, strip_metadata=strip_metadata)
    if suffix == ".xlsx":
        return redact_xlsx_file(input_path, output_path, engine, mode=mode, vault=vault, strip_metadata=strip_metadata)
    if suffix == ".pdf":
        return redact_pdf_file(input_path, output_path, engine, mode=mode, vault=vault, strip_metadata=strip_metadata)
    if suffix in IMAGE_EXTENSIONS:
        return scrub_image_metadata(input_path, output_path)

    # Default: UTF-8 text/code/log/config file
    content = input_path.read_text(encoding="utf-8", errors="replace")
    res = engine.redact(content, mode=mode, vault=vault)
    output_path.write_text(res.output_text, encoding="utf-8")
    return DocumentProcessReport(
        input_path=str(input_path),
        output_path=str(output_path),
        file_type=suffix.lstrip(".") or "text",
        mode=mode.value,
        detection_count=len(res.detections),
        summary_by_type=res.summary_by_type,
        session_id=vault.session_id if vault else None,
    )


def redact_uploaded_bytes(
    filename: str,
    raw_bytes: bytes,
    engine: RedactionEngine,
    mode: RedactionMode = RedactionMode.REVERSIBLE,
    vault: Optional[SessionVault] = None,
    strip_metadata: bool = True,
) -> tuple[bytes, DocumentProcessReport]:
    """Process an in-memory file upload (used by the Local Web Studio)."""
    import tempfile

    suffix = Path(filename).suffix.lower() or ".txt"
    with tempfile.TemporaryDirectory(prefix="cloakvault_") as tmpdir:
        in_path = Path(tmpdir) / f"input{suffix}"
        out_path = Path(tmpdir) / f"output{suffix}"
        in_path.write_bytes(raw_bytes)
        report = redact_file(
            in_path,
            out_path,
            engine=engine,
            mode=mode,
            vault=vault,
            strip_metadata=strip_metadata,
        )
        return out_path.read_bytes(), report
