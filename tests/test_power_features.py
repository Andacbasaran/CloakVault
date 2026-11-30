"""Tests for project config, Git pre-commit hook, directory scanning, HTML audit reports, and new detectors."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cloakvault.cli import main as cli_main
from cloakvault.config import discover_config, load_config_file
from cloakvault.detectors import scan_text
from cloakvault.engine import RedactionEngine
from cloakvault.githook import install_pre_commit_hook, uninstall_pre_commit_hook
from cloakvault.reports import render_html_audit_report, scan_path


class TestPowerFeatures(unittest.TestCase):
    def test_new_cloud_and_platform_secret_detectors(self) -> None:
        sample = (
            "PYPI=pypi-AgEIcHlwaS5vcmcCJDEyMzQ1Njc4OTAabcdef1234567890\n"
            "NPM=npm_1234567890abcdefghijklmnopqrstuvwxyz\n"
            "DISCORD=https://discord.com/api/webhooks/123456789012345678/AbCdEfGhIjKlMnOpQrStUvWxYz123456\n"
            "AZURE=DefaultEndpointsProtocol=https;AccountName=prodstore;AccountKey=abc123XYZ==;EndpointSuffix=core.windows.net\n"
        )
        found = {d.entity_type for d in scan_text(sample)}
        self.assertIn("PYPI_TOKEN", found)
        self.assertIn("NPM_TOKEN", found)
        self.assertIn("DISCORD_WEBHOOK", found)
        self.assertIn("AZURE_CONN_STRING", found)

    def test_project_config_toml_and_init(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / ".cloakvault.toml"
            rc = cli_main(["init", "--path", str(cfg_path)])
            self.assertEqual(rc, 0)
            self.assertTrue(cfg_path.exists())

            cfg = load_config_file(cfg_path)
            self.assertIn("Acme Corp", cfg.custom_entities)
            self.assertEqual(cfg.custom_entities["Acme Corp"], "COMPANY")

            nested = Path(tmp) / "sub" / "deep"
            nested.mkdir(parents=True)
            discovered = discover_config(nested)
            self.assertEqual(discovered.source_path, cfg_path.resolve())

    def test_directory_scan_and_html_audit_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "node_modules").mkdir()
            (root / "src" / "app.py").write_text(
                'API_KEY = "sk-proj-abc1234567890XYZ9876543210abcdef"\nCONTACT = "ops@company.example"\n',
                encoding="utf-8",
            )
            # Should be ignored
            (root / "node_modules" / "ignored.js").write_text(
                'const k = "sk-proj-abc1234567890XYZ9876543210abcdef";\n',
                encoding="utf-8",
            )

            files_scanned, findings = scan_path(root, RedactionEngine())
            self.assertEqual(files_scanned, 1)
            self.assertEqual(len(findings), 2)

            report_html = render_html_audit_report("test-repo", files_scanned, findings)
            self.assertIn("RISK: CRITICAL", report_html)
            self.assertIn("OPENAI_KEY", report_html)
            # Ensure raw secret is never leaked into the HTML audit report
            self.assertNotIn("sk-proj-abc1234567890XYZ9876543210abcdef", report_html)

            out_report = root / "audit.html"
            rc = cli_main(["scan", str(root), "--report", str(out_report), "--fail-on-findings"])
            self.assertEqual(rc, 2)
            self.assertTrue(out_report.exists())

    def test_git_pre_commit_hook_install_and_uninstall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / ".git" / "hooks").mkdir(parents=True)

            hook_path = install_pre_commit_hook(repo)
            self.assertTrue(hook_path.exists())
            content = hook_path.read_text(encoding="utf-8")
            self.assertIn("Managed by CloakVault", content)

            removed = uninstall_pre_commit_hook(repo)
            self.assertTrue(removed)
            self.assertFalse(hook_path.exists())


if __name__ == "__main__":
    unittest.main()
