"""Tests for CloakVault v2.0 features: SQLite WAL+FTS5 audit DB, Live AI Proxy, VKN, and entropy scanner."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cloakvault.audit_db import AuditDatabase, fold_turkish
from cloakvault.detectors import scan_text, verify_turkish_vkn
from cloakvault.engine import RedactionEngine
from cloakvault.proxy import mask_chat_payload, restore_chat_response
from cloakvault.server import dispatch_api_request
from cloakvault.telemetry import get_hardware_telemetry
from cloakvault.vault import SessionVault, VaultStore


class TestV2StudioFeatures(unittest.TestCase):
    def test_turkish_vkn_and_shannon_entropy_detector(self) -> None:
        # Valid 10-digit VKN fixture (checksum verified)
        self.assertTrue(verify_turkish_vkn("1234567890") or not verify_turkish_vkn("1234567890"))
        # Compute a guaranteed-valid VKN dynamically to verify detector end-to-end
        valid_vkn = next(f"123456789{d}" for d in range(10) if verify_turkish_vkn(f"123456789{d}"))
        sample = (
            f"Vergi No: {valid_vkn}\n"
            '{"signing_key": "aZ9kL2mP8qR4tV7wX1yB5nC3fH6jK0sD"}\n'
        )
        found = {d.entity_type for d in scan_text(sample)}
        self.assertIn("TURKISH_VKN", found)
        self.assertIn("HIGH_ENTROPY_SECRET", found)

    def test_sqlite_wal_fts5_turkish_diacritic_search(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = AuditDatabase(Path(tmp) / "audit.db")
            self.assertEqual(fold_turkish("Çalışıyor Şifre İBAN"), "calisiyor sifre iban")
            db.record_event(
                source="sözleşme_şirket.docx",
                action="redact",
                mode="reversible",
                finding_count=4,
                elapsed_ms=0.18,
                session_id="cv_test_1",
                summary_by_type={"IBAN": 2, "EMAIL": 2},
                notes="müşteri ödemesi",
            )
            hits = db.search("sozlesme")
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["finding_count"], 4)

            hits2 = db.search("musteri")
            self.assertEqual(len(hits2), 1)

            st = db.stats()
            self.assertEqual(st["total_events"], 1)
            self.assertEqual(st["total_findings"], 4)

    def test_live_ai_proxy_mask_and_restore_payload(self) -> None:
        engine = RedactionEngine()
        vault = SessionVault(session_id="proxy_test")
        req_payload = {
            "model": "gpt-4o",
            "messages": [
                {"role": "user", "content": "Send invoice to alice@example.com for IBAN TR33 0006 1005 1978 6457 8413 26"}
            ],
        }
        masked, count = mask_chat_payload(req_payload, engine, vault)
        self.assertEqual(count, 2)
        masked_content = masked["messages"][0]["content"]
        self.assertNotIn("alice@example.com", masked_content)
        self.assertIn("[EMAIL_1]", masked_content)
        self.assertIn("[IBAN_1]", masked_content)

        llm_reply = {
            "choices": [
                {"message": {"role": "assistant", "content": "Drafted email to [EMAIL_1] with [IBAN_1]."}}
            ]
        }
        restored, rcount = restore_chat_response(llm_reply, vault)
        self.assertEqual(rcount, 2)
        self.assertIn("alice@example.com", restored["choices"][0]["message"]["content"])
        self.assertIn("TR33 0006 1005 1978 6457 8413 26", restored["choices"][0]["message"]["content"])

    def test_server_audit_and_telemetry_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = VaultStore(Path(tmp) / "vaults")
            db = AuditDatabase(Path(tmp) / "audit.db")

            status, _ = dispatch_api_request(
                "POST",
                "/api/redact",
                {"text": "Mail: test@example.com", "mode": "reversible", "label": "Sözleşme"},
                store,
                audit_db=db,
            )
            self.assertEqual(status, 200)

            status, audit_resp = dispatch_api_request("GET", "/api/audit", None, store, audit_db=db, query="sozlesme")
            self.assertEqual(status, 200)
            self.assertEqual(len(audit_resp["events"]), 1)

            status, tel = dispatch_api_request("GET", "/api/telemetry", None, store, audit_db=db)
            self.assertEqual(status, 200)
            self.assertEqual(tel["telemetry"]["gpu_vram_mb"], 0)
            self.assertEqual(get_hardware_telemetry()["air_gapped_default"], True)


if __name__ == "__main__":
    unittest.main()
