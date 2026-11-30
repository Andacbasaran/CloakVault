"""Unit tests for CloakVault detectors, engine, vault, documents, CLI, and local server."""

from __future__ import annotations

import base64
import json
import tempfile
import threading
import unittest
import urllib.request
import zipfile
from pathlib import Path

from cloakvault.cli import main as cli_main
from cloakvault.detectors import (
    DetectorConfig,
    scan_text,
    verify_iban,
    verify_luhn,
    verify_tckn,
)
from cloakvault.documents import redact_file, scrub_image_metadata
from cloakvault.engine import RedactionEngine, RedactionMode
from cloakvault.server import dispatch_api_request
from cloakvault.vault import VaultStore, decrypt_payload, encrypt_payload


class TestDetectors(unittest.TestCase):
    def test_algorithmic_validators(self) -> None:
        self.assertTrue(verify_iban("TR33 0006 1005 1978 6457 8413 26"))
        self.assertFalse(verify_iban("TR33 0006 1005 1978 6457 8413 27"))
        self.assertTrue(verify_tckn("10000000146"))
        self.assertFalse(verify_tckn("10000000147"))
        self.assertFalse(verify_tckn("01234567890"))
        self.assertTrue(verify_luhn("4532 0151 1283 0366"))
        self.assertFalse(verify_luhn("4532 0151 1283 0367"))
        self.assertFalse(verify_luhn("0000 0000 0000 0000"))

    def test_scan_secrets_and_pii(self) -> None:
        sample = (
            "Email: alice@example.com\n"
            "TCKN: 10000000146\n"
            "IBAN: TR33 0006 1005 1978 6457 8413 26\n"
            "OPENAI_API_KEY=sk-proj-abc1234567890XYZ9876543210abcdef\n"
            "DB=postgres://admin:SuperSecret99@10.0.1.5:5432/app\n"
            "Phone: +90 532 555 44 33\n"
        )
        detections = scan_text(sample)
        found_types = {d.entity_type for d in detections}
        self.assertIn("EMAIL", found_types)
        self.assertIn("TCKN", found_types)
        self.assertIn("IBAN", found_types)
        self.assertIn("OPENAI_KEY", found_types)
        self.assertIn("DB_URI", found_types)
        self.assertIn("PHONE", found_types)
        # Ensure DB_URI won over inner IPV4 overlap
        self.assertNotIn("IPV4", found_types)

    def test_custom_entities_and_allowlist(self) -> None:
        cfg = DetectorConfig(
            custom_entities={"Acme Corp": "COMPANY"},
            allowlist={"public@example.com"},
        )
        text = "Acme Corp sent a notice from public@example.com and private@example.com."
        detections = scan_text(text, cfg)
        types_and_vals = {(d.entity_type, d.value) for d in detections}
        self.assertIn(("COMPANY", "Acme Corp"), types_and_vals)
        self.assertIn(("EMAIL", "private@example.com"), types_and_vals)
        self.assertNotIn(("EMAIL", "public@example.com"), types_and_vals)


class TestEngineAndVault(unittest.TestCase):
    def test_reversible_roundtrip_encrypted_vault(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = VaultStore(Path(tmp))
            vault = store.create_session(label="Unit test")
            engine = RedactionEngine(DetectorConfig(custom_entities={"Acme Corp": "COMPANY"}))
            original = (
                "Acme Corp invoice for alice@example.com — pay TR33 0006 1005 1978 6457 8413 26. "
                "Acme Corp approves."
            )
            res = engine.redact(original, mode=RedactionMode.REVERSIBLE, vault=vault)
            self.assertIn("[COMPANY_1]", res.output_text)
            self.assertEqual(res.output_text.count("[COMPANY_1]"), 2)
            self.assertNotIn("alice@example.com", res.output_text)
            self.assertNotIn("TR33", res.output_text)

            store.save(vault, passphrase="strong-test-passphrase")

            # Wrong passphrase must fail
            with self.assertRaises(ValueError):
                store.load(vault.session_id, passphrase="wrong")

            loaded = store.load(vault.session_id, passphrase="strong-test-passphrase")
            restored, count = loaded.restore(res.output_text)
            self.assertEqual(restored, original)
            self.assertEqual(count, 4)

    def test_crypto_roundtrip(self) -> None:
        raw = b"top-secret-vault-mapping-utf8-\xc3\xa7\xc4\x9f"
        blob = encrypt_payload(raw, "my-pass")
        self.assertEqual(decrypt_payload(blob, "my-pass"), raw)
        with self.assertRaises(ValueError):
            decrypt_payload(blob, "bad-pass")

    def test_destructive_and_partial_modes(self) -> None:
        engine = RedactionEngine()
        text = "Contact: alice@example.com"
        dest = engine.redact(text, mode=RedactionMode.DESTRUCTIVE)
        self.assertEqual(dest.output_text, "Contact: [REDACTED:EMAIL]")
        part = engine.redact(text, mode=RedactionMode.PARTIAL)
        self.assertIn("•", part.output_text)
        self.assertNotIn("alice@example.com", part.output_text)


class TestDocuments(unittest.TestCase):
    def test_docx_redaction_and_metadata_strip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            in_docx = Path(tmp) / "contract.docx"
            out_docx = Path(tmp) / "contract.cloaked.docx"
            doc_xml = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                "<w:body><w:p>"
                "<w:r><w:t>Pay to </w:t></w:r>"
                "<w:r><w:t>TR33 0006 1005 1978 6457 8413 26</w:t></w:r>"
                "</w:p></w:body></w:document>"
            )
            core_xml = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
                'xmlns:dc="http://purl.org/dc/elements/1.1/">'
                "<dc:creator>Secret Author</dc:creator>"
                "<dc:title>Confidential Deal</dc:title>"
                "</cp:coreProperties>"
            )
            with zipfile.ZipFile(in_docx, "w") as zf:
                zf.writestr("word/document.xml", doc_xml)
                zf.writestr("docProps/core.xml", core_xml)

            engine = RedactionEngine()
            report = redact_file(in_docx, out_docx, engine=engine, mode=RedactionMode.DESTRUCTIVE)
            self.assertEqual(report.file_type, "docx")
            self.assertEqual(report.detection_count, 1)
            self.assertGreaterEqual(len(report.metadata_stripped), 2)

            with zipfile.ZipFile(out_docx, "r") as zf:
                out_doc = zf.read("word/document.xml").decode("utf-8")
                out_core = zf.read("docProps/core.xml").decode("utf-8")
                self.assertIn("[REDACTED:IBAN]", out_doc)
                self.assertNotIn("TR33", out_doc)
                self.assertNotIn("Secret Author", out_core)

    def test_image_exif_scrub(self) -> None:
        from PIL import Image, PngImagePlugin

        with tempfile.TemporaryDirectory() as tmp:
            in_png = Path(tmp) / "photo.png"
            out_png = Path(tmp) / "photo.clean.png"
            img = Image.new("RGB", (16, 16), color=(16, 185, 129))
            meta = PngImagePlugin.PngInfo()
            meta.add_text("Author", "Sensitive Photographer")
            meta.add_text("Software", "Secret Camera")
            img.save(in_png, pnginfo=meta)

            report = scrub_image_metadata(in_png, out_png)
            self.assertTrue(out_png.exists())
            self.assertGreaterEqual(len(report.metadata_stripped), 1)
            with Image.open(out_png) as cleaned:
                self.assertNotIn("Author", cleaned.info)


class TestCLIAndServer(unittest.TestCase):
    def test_cli_scan_redact_restore_flow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src_file = tmp_path / "notes.txt"
            masked_file = tmp_path / "notes.masked.txt"
            restored_file = tmp_path / "notes.restored.txt"
            vault_dir = tmp_path / "vaults"
            src_file.write_text("Owner: bob@example.com, TCKN: 10000000146", encoding="utf-8")

            # scan with --fail-on-findings returns exit code 2
            rc_scan = cli_main(["scan", str(src_file), "--fail-on-findings"])
            self.assertEqual(rc_scan, 2)

            # redact
            rc_red = cli_main(
                ["redact", str(src_file), "-o", str(masked_file), "--vault-dir", str(vault_dir)]
            )
            self.assertEqual(rc_red, 0)
            masked_text = masked_file.read_text(encoding="utf-8")
            self.assertNotIn("bob@example.com", masked_text)

            sessions = VaultStore(vault_dir).list_sessions()
            self.assertEqual(len(sessions), 1)
            sid = str(sessions[0]["session_id"])

            # restore
            rc_res = cli_main(
                [
                    "restore",
                    str(masked_file),
                    "--session",
                    sid,
                    "-o",
                    str(restored_file),
                    "--vault-dir",
                    str(vault_dir),
                ]
            )
            self.assertEqual(rc_res, 0)
            self.assertEqual(restored_file.read_text(encoding="utf-8"), src_file.read_text(encoding="utf-8"))

    def test_local_http_server_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = VaultStore(Path(tmp))
            status, health = dispatch_api_request("GET", "/api/health", None, store)
            self.assertEqual(status, 200)
            self.assertEqual(health["status"], "ok")
            self.assertTrue(health["air_gapped"])

            status, red = dispatch_api_request(
                "POST",
                "/api/redact",
                {"text": "Email: dev@example.com", "mode": "reversible"},
                store,
            )
            self.assertEqual(status, 200)
            self.assertEqual(red["output_text"], "Email: [EMAIL_1]")
            sid = red["session_id"]

            status, restored = dispatch_api_request(
                "POST",
                "/api/restore",
                {"text": "Hi [EMAIL_1]!", "session_id": sid},
                store,
            )
            self.assertEqual(status, 200)
            self.assertEqual(restored["restored_text"], "Hi dev@example.com!")

            b64 = base64.b64encode(b"SECRET_KEY=sk-proj-abc1234567890XYZ9876543210abcdef").decode("ascii")
            status, fres = dispatch_api_request(
                "POST",
                "/api/redact-file",
                {"filename": "app.env", "content_base64": b64, "mode": "destructive"},
                store,
            )
            self.assertEqual(status, 200)
            self.assertGreaterEqual(fres["detection_count"], 1)

            status, vlist = dispatch_api_request("GET", "/api/vaults", None, store)
            self.assertEqual(status, 200)
            self.assertEqual(len(vlist["sessions"]), 1)

            status, vdel = dispatch_api_request("DELETE", f"/api/vaults/{sid}", None, store)
            self.assertEqual(status, 200)
            self.assertTrue(vdel["deleted"])


if __name__ == "__main__":
    unittest.main()
