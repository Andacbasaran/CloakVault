"""Live OpenAI-compatible Local AI Privacy Proxy.

Intercepts outgoing `/v1/chat/completions` requests on 127.0.0.1, reversibly
masks secrets/PII in user/system messages before forwarding to the configured
upstream LLM API, and transparently restores placeholders in the LLM's reply.

Air-gapped by default: only forwards traffic when explicitly launched via
`cloakvault proxy --upstream <URL>`.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional

from .audit_db import AuditDatabase
from .engine import RedactionEngine, RedactionMode
from .vault import SessionVault, VaultStore


def mask_chat_payload(
    payload: dict[str, Any],
    engine: RedactionEngine,
    vault: SessionVault,
) -> tuple[dict[str, Any], int]:
    """Reversibly mask all string message contents in an OpenAI chat payload."""
    cloned = json.loads(json.dumps(payload))
    total_findings = 0
    messages = cloned.get("messages")
    if isinstance(messages, list):
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            content = msg.get("content")
            if isinstance(content, str):
                res = engine.redact(content, mode=RedactionMode.REVERSIBLE, vault=vault)
                msg["content"] = res.output_text
                total_findings += len(res.detections)
            elif isinstance(content, list):
                for part in content:
                    if isinstance(part, dict) and part.get("type") == "text" and isinstance(part.get("text"), str):
                        res = engine.redact(part["text"], mode=RedactionMode.REVERSIBLE, vault=vault)
                        part["text"] = res.output_text
                        total_findings += len(res.detections)
    return cloned, total_findings


def restore_chat_response(
    response_payload: dict[str, Any],
    vault: SessionVault,
) -> tuple[dict[str, Any], int]:
    """Restore placeholders inside an OpenAI chat completion response."""
    cloned = json.loads(json.dumps(response_payload))
    total_restored = 0
    choices = cloned.get("choices")
    if isinstance(choices, list):
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            msg = choice.get("message")
            if isinstance(msg, dict) and isinstance(msg.get("content"), str):
                restored, count = vault.restore(msg["content"])
                msg["content"] = restored
                total_restored += count
    return cloned, total_restored


def create_privacy_proxy(
    upstream_url: str,
    host: str = "127.0.0.1",
    port: int = 8788,
    engine: Optional[RedactionEngine] = None,
    vault_store: Optional[VaultStore] = None,
    audit_db: Optional[AuditDatabase] = None,
) -> ThreadingHTTPServer:
    """Create a local-only OpenAI-compatible privacy proxy server."""
    clean_upstream = upstream_url.rstrip("/")
    redactor = engine or RedactionEngine()
    store = vault_store or VaultStore()
    db = audit_db or AuditDatabase()

    class PrivacyProxyHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length) if length > 0 else b"{}"
            try:
                payload = json.loads(raw_body.decode("utf-8"))
            except Exception as exc:
                self._write_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON: {exc}"})
                return

            vault = store.create_session(label=f"AI Proxy {self.path}")
            masked_payload, findings = mask_chat_payload(payload, redactor, vault)
            if findings > 0:
                store.save(vault)
                db.record_event(
                    source=f"proxy:{self.path}",
                    action="proxy_mask",
                    mode="reversible",
                    finding_count=findings,
                    session_id=vault.session_id,
                    notes=f"upstream={clean_upstream}",
                )

            forward_headers = {"Content-Type": "application/json"}
            for hdr in ("Authorization", "OpenAI-Organization", "OpenAI-Project", "x-api-key", "anthropic-version"):
                if hdr in self.headers:
                    forward_headers[hdr] = self.headers[hdr]

            target = f"{clean_upstream}{self.path}"
            req = urllib.request.Request(
                target,
                data=json.dumps(masked_payload).encode("utf-8"),
                headers=forward_headers,
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=120) as resp:
                    resp_bytes = resp.read()
                    resp_status = resp.status
            except urllib.error.HTTPError as err:
                resp_bytes = err.read()
                resp_status = err.code
            except Exception as exc:
                self._write_json(HTTPStatus.BAD_GATEWAY, {"error": f"Upstream error: {exc}"})
                return

            try:
                resp_json = json.loads(resp_bytes.decode("utf-8"))
                restored_json, restored_count = restore_chat_response(resp_json, vault)
                out_bytes = json.dumps(restored_json, ensure_ascii=False).encode("utf-8")
            except Exception:
                out_bytes = resp_bytes
                restored_count = 0

            self.send_response(resp_status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(out_bytes)))
            self.send_header("X-CloakVault-Masked", str(findings))
            self.send_header("X-CloakVault-Restored", str(restored_count))
            self.send_header("X-CloakVault-Session", vault.session_id)
            self.end_headers()
            self.wfile.write(out_bytes)

        def _write_json(self, status: int, obj: dict[str, Any]) -> None:
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return ThreadingHTTPServer((host, port), PrivacyProxyHandler)


def run_privacy_proxy(
    upstream_url: str,
    host: str = "127.0.0.1",
    port: int = 8788,
    engine: Optional[RedactionEngine] = None,
) -> None:
    server = create_privacy_proxy(upstream_url=upstream_url, host=host, port=port, engine=engine)
    print(f"CloakVault Live AI Privacy Proxy listening on http://{host}:{port}")
    print(f"Forwarding masked requests to: {upstream_url}")
    print("Point any OpenAI-compatible SDK/IDE to base_url='http://127.0.0.1:%d/v1'. Press Ctrl+C to stop." % port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down CloakVault Privacy Proxy...")
    finally:
        server.server_close()
