"""Air-gapped local HTTP server (127.0.0.1 only) powering CloakVault Web Studio."""

from __future__ import annotations

import base64
import json
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

from . import __version__
from .audit_db import AuditDatabase
from .detectors import CATEGORIES, DetectorConfig
from .documents import redact_uploaded_bytes
from .engine import RedactionEngine, RedactionMode
from .telemetry import get_hardware_telemetry
from .vault import VaultStore

_WEB_DIR = Path(__file__).parent / "web"
_MAX_BODY_BYTES = 25 * 1024 * 1024  # 25 MB local upload limit


def _parse_custom_entities(raw: Any) -> dict[str, str]:
    result: dict[str, str] = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            if str(k).strip():
                result[str(k).strip()] = str(v).strip() or "CUSTOM"
    elif isinstance(raw, str):
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            if ":" in line:
                term, label = line.split(":", 1)
                if term.strip():
                    result[term.strip()] = label.strip() or "CUSTOM"
            else:
                result[line] = "CUSTOM"
    return result


def dispatch_api_request(
    method: str,
    path: str,
    data: Optional[dict[str, Any]],
    store: VaultStore,
    audit_db: Optional[AuditDatabase] = None,
    query: str = "",
) -> tuple[int, dict[str, Any]]:
    """Pure in-process API router used by both HTTP handler and unit tests."""
    payload_in = data or {}
    if method == "GET":
        if path == "/api/health":
            return HTTPStatus.OK, {
                "status": "ok",
                "version": __version__,
                "air_gapped": True,
                "categories": list(CATEGORIES),
            }
        if path == "/api/telemetry":
            return HTTPStatus.OK, {
                "telemetry": get_hardware_telemetry(),
                "audit_stats": audit_db.stats() if audit_db else {"total_events": 0, "total_findings": 0, "avg_elapsed_ms": 0.0},
            }
        if path == "/api/audit":
            events = audit_db.search(query=query, limit=100) if audit_db else []
            stats = audit_db.stats() if audit_db else {"total_events": 0, "total_findings": 0, "avg_elapsed_ms": 0.0}
            return HTTPStatus.OK, {"events": events, "stats": stats}
        if path == "/api/vaults":
            store.purge_expired()
            return HTTPStatus.OK, {"sessions": store.list_sessions()}
        return HTTPStatus.NOT_FOUND, {"error": "Not found"}

    if method == "DELETE":
        if path.startswith("/api/vaults/"):
            session_id = path.removeprefix("/api/vaults/").strip()
            deleted = store.delete(session_id)
            return HTTPStatus.OK, {"deleted": deleted, "session_id": session_id}
        return HTTPStatus.NOT_FOUND, {"error": "Not found"}

    if method == "POST":
        try:
            if path == "/api/redact":
                text = str(payload_in.get("text", ""))
                mode = RedactionMode(str(payload_in.get("mode", "reversible")).lower())
                categories = set(payload_in.get("categories") or CATEGORIES)
                custom_entities = _parse_custom_entities(payload_in.get("custom_entities"))
                passphrase = payload_in.get("passphrase") or None
                label = str(payload_in.get("label", "")).strip()

                config = DetectorConfig(enabled_categories=categories, custom_entities=custom_entities)
                engine = RedactionEngine(config=config)
                vault = store.create_session(label=label or "Web Studio Session") if mode == RedactionMode.REVERSIBLE else None
                result = engine.redact(text, mode=mode, vault=vault)
                if vault is not None and result.detections:
                    store.save(vault, passphrase=passphrase)
                if audit_db is not None and result.detections:
                    audit_db.record_event(
                        source=label or "web_studio:text",
                        action="redact",
                        mode=result.mode.value,
                        finding_count=len(result.detections),
                        elapsed_ms=result.elapsed_ms,
                        session_id=vault.session_id if vault else None,
                        summary_by_type=result.summary_by_type,
                    )

                return HTTPStatus.OK, {
                    "output_text": result.output_text,
                    "mode": result.mode.value,
                    "elapsed_ms": result.elapsed_ms,
                    "session_id": vault.session_id if (vault and result.detections) else None,
                    "encrypted": bool(passphrase) if (vault and result.detections) else False,
                    "detection_count": len(result.detections),
                    "summary_by_type": result.summary_by_type,
                    "summary_by_category": result.summary_by_category,
                    "replacements": result.replacements,
                    "detections": [
                        {
                            "entity_type": d.entity_type,
                            "category": d.category,
                            "start": d.start,
                            "end": d.end,
                            "confidence": d.confidence,
                        }
                        for d in result.detections
                    ],
                }

            if path == "/api/restore":
                masked_text = str(payload_in.get("text", ""))
                session_id = str(payload_in.get("session_id", "")).strip()
                passphrase = payload_in.get("passphrase") or None
                if not session_id:
                    return HTTPStatus.BAD_REQUEST, {"error": "session_id is required."}
                vault = store.load(session_id, passphrase=passphrase)
                restored, count = vault.restore(masked_text)
                return HTTPStatus.OK, {
                    "restored_text": restored,
                    "replacements": count,
                    "session_id": session_id,
                }

            if path == "/api/redact-file":
                filename = str(payload_in.get("filename", "document.txt"))
                content_b64 = str(payload_in.get("content_base64", ""))
                mode = RedactionMode(str(payload_in.get("mode", "reversible")).lower())
                strip_metadata = bool(payload_in.get("strip_metadata", True))
                categories = set(payload_in.get("categories") or CATEGORIES)
                custom_entities = _parse_custom_entities(payload_in.get("custom_entities"))
                passphrase = payload_in.get("passphrase") or None

                raw_bytes = base64.b64decode(content_b64)
                config = DetectorConfig(enabled_categories=categories, custom_entities=custom_entities)
                engine = RedactionEngine(config=config)
                vault = store.create_session(label=f"File: {filename}") if mode == RedactionMode.REVERSIBLE else None

                out_bytes, report = redact_uploaded_bytes(
                    filename=filename,
                    raw_bytes=raw_bytes,
                    engine=engine,
                    mode=mode,
                    vault=vault,
                    strip_metadata=strip_metadata,
                )
                if vault is not None and vault.placeholder_to_value:
                    store.save(vault, passphrase=passphrase)
                if audit_db is not None:
                    audit_db.record_event(
                        source=f"file:{filename}",
                        action="redact_file",
                        mode=report.mode,
                        finding_count=report.detection_count,
                        session_id=vault.session_id if (vault and vault.placeholder_to_value) else None,
                        summary_by_type=report.summary_by_type,
                        notes=f"metadata_stripped={len(report.metadata_stripped)}",
                    )

                stem = Path(filename).stem
                suffix = Path(filename).suffix or ".txt"
                out_filename = f"{stem}.cloaked{suffix}"
                return HTTPStatus.OK, {
                    "filename": out_filename,
                    "content_base64": base64.b64encode(out_bytes).decode("ascii"),
                    "file_type": report.file_type,
                    "mode": report.mode,
                    "detection_count": report.detection_count,
                    "summary_by_type": report.summary_by_type,
                    "metadata_stripped": report.metadata_stripped,
                    "session_id": vault.session_id if (vault and vault.placeholder_to_value) else None,
                    "notes": report.notes,
                }

            if path == "/api/vaults/purge":
                return HTTPStatus.OK, {"removed": store.purge_all()}

            return HTTPStatus.NOT_FOUND, {"error": "Not found"}
        except FileNotFoundError as exc:
            return HTTPStatus.NOT_FOUND, {"error": str(exc)}
        except ValueError as exc:
            return HTTPStatus.BAD_REQUEST, {"error": str(exc)}
        except Exception as exc:
            return HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)}

    return HTTPStatus.METHOD_NOT_ALLOWED, {"error": "Method not allowed"}


def create_server(
    host: str = "127.0.0.1",
    port: int = 8787,
    vault_store: Optional[VaultStore] = None,
    audit_db: Optional[AuditDatabase] = None,
) -> ThreadingHTTPServer:
    """Create a configured local-only ThreadingHTTPServer."""
    from urllib.parse import parse_qs

    store = vault_store or VaultStore()
    db = audit_db or AuditDatabase()
    index_html = (_WEB_DIR / "index.html").read_bytes()

    class CloakVaultHandler(BaseHTTPRequestHandler):
        server_version = f"CloakVault/{__version__}"

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def _send_json(self, payload: dict[str, Any], status: int = HTTPStatus.OK) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length > _MAX_BODY_BYTES:
                raise ValueError("Payload exceeds 25 MB local limit.")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            return json.loads(raw.decode("utf-8"))

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path in ("/", "/index.html"):
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(index_html)))
                self.send_header("Cache-Control", "no-store")
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self';",
                )
                self.end_headers()
                self.wfile.write(index_html)
                return
            qs = parse_qs(parsed.query)
            q_val = qs.get("q", [""])[0]
            status, body = dispatch_api_request("GET", parsed.path, None, store, audit_db=db, query=q_val)
            self._send_json(body, status=status)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            try:
                data = self._read_json()
            except Exception as exc:
                self._send_json({"error": f"Invalid JSON payload: {exc}"}, status=HTTPStatus.BAD_REQUEST)
                return
            status, body = dispatch_api_request("POST", parsed.path, data, store, audit_db=db)
            self._send_json(body, status=status)

        def do_DELETE(self) -> None:
            parsed = urlparse(self.path)
            status, body = dispatch_api_request("DELETE", parsed.path, None, store, audit_db=db)
            self._send_json(body, status=status)

    return ThreadingHTTPServer((host, port), CloakVaultHandler)


def run_studio(host: str = "127.0.0.1", port: int = 8787, open_browser: bool = True) -> None:
    """Start CloakVault Local Web Studio and optionally open the browser."""
    server = create_server(host=host, port=port)
    url = f"http://{host}:{port}"
    print(f"CloakVault Local Web Studio running at {url} (100% air-gapped, 127.0.0.1 only)")
    print("Press Ctrl+C to stop.")
    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down CloakVault Web Studio...")
    finally:
        server.server_close()
