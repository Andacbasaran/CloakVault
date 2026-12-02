"""Command-line interface for CloakVault (`cloakvault` / `cloak`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional, Sequence

from . import __version__
from .audit_db import AuditDatabase
from .clipboard import mask_clipboard_once, restore_clipboard_once, watch_clipboard
from .config import ProjectConfig, discover_config, load_config_file
from .documents import redact_file, scrub_image_metadata
from .engine import RedactionEngine, RedactionMode, _partial_mask
from .githook import install_pre_commit_hook, uninstall_pre_commit_hook
from .proxy import run_privacy_proxy
from .reports import FileFinding, render_html_audit_report, scan_path
from .server import run_studio
from .telemetry import check_for_updates, get_hardware_telemetry
from .vault import VaultStore


def _parse_entities(entries: Sequence[str]) -> dict[str, str]:
    custom: dict[str, str] = {}
    for item in entries:
        if ":" in item:
            term, label = item.split(":", 1)
            custom[term.strip()] = label.strip() or "CUSTOM"
        else:
            custom[item.strip()] = "CUSTOM"
    return custom


def _parse_categories(raw: Optional[str]) -> Optional[set[str]]:
    if not raw:
        return None
    return {part.strip().upper() for part in raw.split(",") if part.strip()}


def _load_project_config(args: argparse.Namespace) -> ProjectConfig:
    cfg_arg = getattr(args, "config", None)
    if cfg_arg:
        return load_config_file(Path(cfg_arg))
    return discover_config()


def _build_engine(args: argparse.Namespace, proj_cfg: Optional[ProjectConfig] = None) -> RedactionEngine:
    cfg_src = proj_cfg or _load_project_config(args)
    det_cfg = cfg_src.to_detector_config(
        override_categories=_parse_categories(getattr(args, "categories", None)),
        extra_entities=_parse_entities(getattr(args, "entity", []) or []),
        extra_allowlist=set(getattr(args, "allow", []) or []),
        ignore_private_ips=bool(getattr(args, "ignore_private_ips", False)),
    )
    return RedactionEngine(config=det_cfg)


def _cmd_scan(args: argparse.Namespace) -> int:
    proj_cfg = _load_project_config(args)
    engine = _build_engine(args, proj_cfg)

    if args.input == "-" or args.input is None:
        text = sys.stdin.read()
        source = "<stdin>"
        detections = engine.scan(text)
        files_scanned = 1
        findings = [
            FileFinding(
                file_path=source,
                line_number=text.count("\n", 0, d.start) + 1,
                entity_type=d.entity_type,
                category=d.category,
                masked_preview=_partial_mask(d.value),
                confidence=d.confidence,
            )
            for d in detections
        ]
    else:
        target = Path(args.input)
        source = str(target)
        files_scanned, findings = scan_path(target, engine=engine, ignore_paths=proj_cfg.ignore_paths)

    if args.report:
        html_doc = render_html_audit_report(source_label=source, files_scanned=files_scanned, findings=findings)
        Path(args.report).write_text(html_doc, encoding="utf-8")

    if args.json:
        payload = {
            "source": source,
            "files_scanned": files_scanned,
            "count": len(findings),
            "findings": [
                {
                    "file": f.file_path,
                    "line": f.line_number,
                    "entity_type": f.entity_type,
                    "category": f.category,
                    "masked_preview": f.masked_preview,
                    "confidence": f.confidence,
                }
                for f in findings
            ],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        if not findings:
            print(f"[OK] No sensitive entities detected across {files_scanned} file(s) in {source}.")
        else:
            counts: dict[str, int] = {}
            for f in findings:
                counts[f.entity_type] = counts.get(f.entity_type, 0) + 1
            print(f"[WARN] Found {len(findings)} sensitive entities across {files_scanned} file(s) in {source}:")
            for k, v in sorted(counts.items()):
                print(f"  - {k}: {v}")
            for f in findings[:15]:
                print(f"    {f.file_path}:{f.line_number} [{f.entity_type}] {f.masked_preview}")
            if len(findings) > 15:
                print(f"    ... and {len(findings) - 15} more.")
        if args.report:
            print(f"Wrote HTML audit report: {args.report}")

    if args.fail_on_findings and findings:
        return 2
    return 0


def _cmd_redact(args: argparse.Namespace) -> int:
    engine = _build_engine(args)
    mode = RedactionMode(args.mode)
    store = VaultStore(Path(args.vault_dir)) if args.vault_dir else VaultStore()
    vault = (
        store.create_session(label=args.label or str(args.input or "stdin"), ttl_seconds=args.ttl)
        if mode == RedactionMode.REVERSIBLE
        else None
    )

    if args.input == "-" or args.input is None:
        text = sys.stdin.read()
        res = engine.redact(text, mode=mode, vault=vault)
        if vault is not None and res.detections:
            store.save(vault, passphrase=args.passphrase)
            print(f"[cloakvault] session={vault.session_id} findings={len(res.detections)}", file=sys.stderr)
        if args.output:
            Path(args.output).write_text(res.output_text, encoding="utf-8")
        else:
            sys.stdout.write(res.output_text)
        return 0

    in_path = Path(args.input)
    out_path = Path(args.output) if args.output else in_path.with_name(f"{in_path.stem}.cloaked{in_path.suffix}")
    report = redact_file(
        in_path,
        out_path,
        engine=engine,
        mode=mode,
        vault=vault,
        strip_metadata=not args.keep_metadata,
    )
    if vault is not None and vault.placeholder_to_value:
        store.save(vault, passphrase=args.passphrase)

    if args.report and in_path.is_file():
        _, findings = scan_path(in_path, engine=engine)
        preview = out_path.read_text(encoding="utf-8", errors="replace") if report.file_type not in ("docx", "xlsx", "pdf", "png", "jpg", "jpeg", "webp") else None
        html_doc = render_html_audit_report(
            source_label=str(in_path),
            files_scanned=1,
            findings=findings,
            masked_preview=preview,
        )
        Path(args.report).write_text(html_doc, encoding="utf-8")

    if args.json:
        print(
            json.dumps(
                {
                    "input": report.input_path,
                    "output": report.output_path,
                    "file_type": report.file_type,
                    "mode": report.mode,
                    "detection_count": report.detection_count,
                    "summary_by_type": report.summary_by_type,
                    "metadata_stripped": report.metadata_stripped,
                    "session_id": report.session_id,
                    "notes": report.notes,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(f"Wrote {report.output_path} ({report.detection_count} findings, mode={report.mode})")
        if report.session_id and vault and vault.placeholder_to_value:
            print(f"Reversible session saved: {report.session_id}")
        if report.metadata_stripped:
            print(f"Stripped metadata ({len(report.metadata_stripped)}): {', '.join(report.metadata_stripped[:6])}")
        if args.report:
            print(f"Wrote HTML audit report: {args.report}")
        for note in report.notes:
            print(f"Note: {note}")
    return 0


def _cmd_restore(args: argparse.Namespace) -> int:
    store = VaultStore(Path(args.vault_dir)) if args.vault_dir else VaultStore()
    vault = store.load(args.session, passphrase=args.passphrase)
    if args.input == "-" or args.input is None:
        masked = sys.stdin.read()
    else:
        masked = Path(args.input).read_text(encoding="utf-8", errors="replace")

    restored, count = vault.restore(masked)
    if args.output:
        Path(args.output).write_text(restored, encoding="utf-8")
        print(f"Restored {count} placeholders into {args.output}")
    else:
        sys.stdout.write(restored)
        print(f"\n[cloakvault] restored={count}", file=sys.stderr)
    return 0


def _cmd_scrub(args: argparse.Namespace) -> int:
    in_path = Path(args.input)
    out_path = Path(args.output) if args.output else in_path.with_name(f"{in_path.stem}.clean{in_path.suffix}")
    report = scrub_image_metadata(in_path, out_path)
    print(f"Scrubbed {report.output_path} ({len(report.metadata_stripped)} metadata entries removed)")
    return 0


def _cmd_clip(args: argparse.Namespace) -> int:
    store = VaultStore(Path(args.vault_dir)) if args.vault_dir else VaultStore()
    if args.restore:
        if not args.session:
            print("Error: --session is required with --restore.", file=sys.stderr)
            return 1
        count = restore_clipboard_once(store, args.session, passphrase=args.passphrase)
        print(f"Restored {count} placeholder(s) in clipboard.")
        return 0

    engine = _build_engine(args)
    mode = RedactionMode(args.mode)
    if args.watch:
        watch_clipboard(engine, store, mode=mode, passphrase=args.passphrase, poll_interval=args.interval)
        return 0

    count, sid = mask_clipboard_once(engine, store, mode=mode, passphrase=args.passphrase)
    if count == 0:
        print("Clipboard is already clean (0 findings).")
    else:
        print(f"Masked {count} sensitive entity(ies) in clipboard.")
        if sid:
            print(f"Reversible session saved: {sid}")
    return 0


def _cmd_git_hook(args: argparse.Namespace) -> int:
    repo_dir = Path(args.repo)
    if args.hook_action == "install":
        hook_path = install_pre_commit_hook(repo_dir, force=args.force)
        print(f"Installed CloakVault pre-commit secret guard at {hook_path}")
        return 0
    if args.hook_action == "uninstall":
        removed = uninstall_pre_commit_hook(repo_dir)
        print("Removed CloakVault pre-commit hook." if removed else "No CloakVault hook installed.")
        return 0
    return 1


def _cmd_init(args: argparse.Namespace) -> int:
    target = Path(args.path)
    if target.exists() and not args.force:
        print(f"Config already exists at {target}. Use --force to overwrite.", file=sys.stderr)
        return 1
    template = (
        "# CloakVault project configuration\n"
        'enabled_categories = ["SECRET", "FINANCIAL", "PII", "NETWORK", "CUSTOM"]\n'
        "disabled_types = []\n"
        "detect_private_ips = true\n"
        'allowlist = ["example@example.com", "127.0.0.1"]\n'
        'ignore_paths = ["tests/fixtures"]\n\n'
        "[custom_entities]\n"
        '"Acme Corp" = "COMPANY"\n'
        '"Project Apollo" = "PROJECT"\n'
    )
    target.write_text(template, encoding="utf-8")
    print(f"Created {target}")
    return 0


def _cmd_proxy(args: argparse.Namespace) -> int:
    engine = _build_engine(args)
    run_privacy_proxy(upstream_url=args.upstream, host=args.host, port=args.port, engine=engine)
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    db = AuditDatabase(Path(args.db)) if args.db else AuditDatabase()
    if args.export:
        Path(args.export).write_text(db.export_json(limit=args.limit), encoding="utf-8")
        print(f"Exported audit log to {args.export}")
        return 0
    events = db.search(query=args.query or "", limit=args.limit)
    if args.json:
        print(json.dumps({"stats": db.stats(), "events": events}, ensure_ascii=False, indent=2))
        return 0
    st = db.stats()
    print(f"Audit DB: {st['total_events']} events · {st['total_findings']} total findings · avg {st['avg_elapsed_ms']} ms")
    for e in events:
        print(f"  #{e['id']} [{e['action']}/{e['mode']}] {e['source']} — {e['finding_count']} findings ({e['elapsed_ms']} ms)")
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    info = get_hardware_telemetry()
    if args.check_update:
        try:
            info["update"] = check_for_updates()
        except Exception as exc:
            info["update_error"] = str(exc)
    print(json.dumps(info, indent=2))
    return 0


def _cmd_vault(args: argparse.Namespace) -> int:
    store = VaultStore(Path(args.vault_dir)) if args.vault_dir else VaultStore()
    if args.vault_action == "list":
        sessions = store.list_sessions()
        if args.json:
            print(json.dumps(sessions, indent=2))
            return 0
        if not sessions:
            print("No local vaults found.")
            return 0
        for s in sessions:
            enc = "encrypted" if s["encrypted"] else "plain"
            status = "expired" if s["expired"] else "active"
            print(f"{s['session_id']}  entities={s['entity_count']}  [{enc}, {status}]  {s['label']}")
        return 0
    if args.vault_action == "delete":
        ok = store.delete(args.session_id)
        print("Deleted." if ok else "Session not found.")
        return 0 if ok else 1
    if args.vault_action == "purge":
        removed = store.purge_all() if args.all else store.purge_expired()
        print(f"Removed {removed} vault(s).")
        return 0
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloakvault",
        description="CloakVault — 100% local, reversible AI privacy shield & true document/metadata redactor.",
    )
    parser.add_argument("-V", "--version", action="version", version=f"cloakvault {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # scan
    p_scan = sub.add_parser("scan", help="Scan a file, directory, or stdin for PII, secrets, IBANs, and TCKNs.")
    p_scan.add_argument("input", nargs="?", default="-", help="File path, directory, or '-' for stdin.")
    p_scan.add_argument("--config", help="Path to .cloakvault.toml or .cloakvault.json.")
    p_scan.add_argument("--categories", help="Comma-separated categories (SECRET,FINANCIAL,PII,NETWORK,CUSTOM).")
    p_scan.add_argument("--entity", action="append", help="Custom entity as 'Text:LABEL'.")
    p_scan.add_argument("--allow", action="append", help="Allowlisted literal value to ignore.")
    p_scan.add_argument("--ignore-private-ips", action="store_true", help="Ignore RFC1918/loopback IPs.")
    p_scan.add_argument("--report", help="Write a self-contained HTML audit report to this path.")
    p_scan.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_scan.add_argument("--fail-on-findings", action="store_true", help="Exit with code 2 if findings exist (CI/pre-commit).")
    p_scan.set_defaults(func=_cmd_scan)

    # redact
    p_red = sub.add_parser("redact", help="Mask or redact text, DOCX, XLSX, PDF, or images.")
    p_red.add_argument("input", nargs="?", default="-", help="Input file path or '-' for stdin.")
    p_red.add_argument("-o", "--output", help="Output file path.")
    p_red.add_argument("--mode", choices=["reversible", "destructive", "partial"], default="reversible")
    p_red.add_argument("--config", help="Path to .cloakvault.toml or .cloakvault.json.")
    p_red.add_argument("--categories", help="Comma-separated categories.")
    p_red.add_argument("--entity", action="append", help="Custom entity as 'Text:LABEL'.")
    p_red.add_argument("--allow", action="append", help="Allowlisted value.")
    p_red.add_argument("--ignore-private-ips", action="store_true")
    p_red.add_argument("--passphrase", help="Optional passphrase to encrypt the local vault.")
    p_red.add_argument("--label", help="Human-readable label for the vault session.")
    p_red.add_argument("--ttl", type=int, default=86400, help="Vault TTL in seconds (default: 86400).")
    p_red.add_argument("--keep-metadata", action="store_true", help="Do not strip hidden document metadata.")
    p_red.add_argument("--report", help="Write a self-contained HTML audit report to this path.")
    p_red.add_argument("--vault-dir", help="Custom directory for local vaults.")
    p_red.add_argument("--json", action="store_true", help="Emit JSON report.")
    p_red.set_defaults(func=_cmd_redact)

    # restore
    p_res = sub.add_parser("restore", help="Restore an AI response using a saved local session vault.")
    p_res.add_argument("input", nargs="?", default="-", help="Masked file path or '-' for stdin.")
    p_res.add_argument("-s", "--session", required=True, help="Session ID from `cloakvault redact`.")
    p_res.add_argument("-o", "--output", help="Output file path.")
    p_res.add_argument("--passphrase", help="Passphrase if the session vault is encrypted.")
    p_res.add_argument("--vault-dir", help="Custom directory for local vaults.")
    p_res.set_defaults(func=_cmd_restore)

    # clip
    p_clip = sub.add_parser("clip", help="Mask, restore, or live-watch your system clipboard.")
    p_clip.add_argument("--mode", choices=["reversible", "destructive", "partial"], default="reversible")
    p_clip.add_argument("--watch", action="store_true", help="Continuously auto-mask copied sensitive text.")
    p_clip.add_argument("--interval", type=float, default=0.6, help="Clipboard watch poll interval in seconds.")
    p_clip.add_argument("--restore", action="store_true", help="Restore placeholders currently in clipboard.")
    p_clip.add_argument("-s", "--session", help="Session ID when using --restore.")
    p_clip.add_argument("--config", help="Path to .cloakvault.toml or .cloakvault.json.")
    p_clip.add_argument("--categories", help="Comma-separated categories.")
    p_clip.add_argument("--entity", action="append", help="Custom entity as 'Text:LABEL'.")
    p_clip.add_argument("--allow", action="append", help="Allowlisted value.")
    p_clip.add_argument("--passphrase", help="Optional vault passphrase.")
    p_clip.add_argument("--vault-dir", help="Custom directory for local vaults.")
    p_clip.set_defaults(func=_cmd_clip)

    # git-hook
    p_hook = sub.add_parser("git-hook", help="Install or remove CloakVault's Git pre-commit secret guard.")
    p_hook.add_argument("hook_action", choices=["install", "uninstall"])
    p_hook.add_argument("--repo", default=".", help="Path to Git repository root (default: '.').")
    p_hook.add_argument("--force", action="store_true", help="Overwrite an existing pre-commit hook.")
    p_hook.set_defaults(func=_cmd_git_hook)

    # init
    p_init = sub.add_parser("init", help="Create a starter .cloakvault.toml configuration file.")
    p_init.add_argument("--path", default=".cloakvault.toml", help="Config file path (default: .cloakvault.toml).")
    p_init.add_argument("--force", action="store_true", help="Overwrite if file already exists.")
    p_init.set_defaults(func=_cmd_init)

    # scrub
    p_scrub = sub.add_parser("scrub", help="Strip EXIF, GPS, XMP, and hidden metadata from an image.")
    p_scrub.add_argument("input", help="Input image path (.png, .jpg, .jpeg, .webp).")
    p_scrub.add_argument("-o", "--output", help="Output clean image path.")
    p_scrub.set_defaults(func=_cmd_scrub)

    # vault
    p_vault = sub.add_parser("vault", help="Manage local reversible session vaults.")
    p_vault.add_argument("--vault-dir", help="Custom directory for local vaults.")
    vsub = p_vault.add_subparsers(dest="vault_action", required=True)
    v_list = vsub.add_parser("list", help="List saved local vaults.")
    v_list.add_argument("--json", action="store_true")
    v_del = vsub.add_parser("delete", help="Delete one session vault.")
    v_del.add_argument("session_id")
    v_purge = vsub.add_parser("purge", help="Purge expired (or --all) session vaults.")
    v_purge.add_argument("--all", action="store_true")
    p_vault.set_defaults(func=_cmd_vault)

    # ui
    p_ui = sub.add_parser("ui", help="Launch the 100% air-gapped Local Web Studio 2.0 (127.0.0.1).")
    p_ui.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    p_ui.add_argument("--port", type=int, default=8787, help="Bind port (default: 8787).")
    p_ui.add_argument("--no-browser", action="store_true", help="Do not auto-open the browser.")
    p_ui.set_defaults(func=lambda a: (run_studio(host=a.host, port=a.port, open_browser=not a.no_browser), 0)[1])

    # proxy
    p_proxy = sub.add_parser("proxy", help="Run a live OpenAI-compatible local AI Privacy Proxy on 127.0.0.1.")
    p_proxy.add_argument("--upstream", required=True, help="Upstream API base URL (e.g. https://api.openai.com).")
    p_proxy.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    p_proxy.add_argument("--port", type=int, default=8788, help="Bind port (default: 8788).")
    p_proxy.add_argument("--config", help="Path to .cloakvault.toml or .cloakvault.json.")
    p_proxy.add_argument("--entity", action="append", help="Custom entity as 'Text:LABEL'.")
    p_proxy.set_defaults(func=_cmd_proxy)

    # audit
    p_audit = sub.add_parser("audit", help="Search or export the SQLite WAL + FTS5 local audit log.")
    p_audit.add_argument("query", nargs="?", default="", help="Turkish diacritic-insensitive FTS5 search query.")
    p_audit.add_argument("--limit", type=int, default=30, help="Max results (default: 30).")
    p_audit.add_argument("--export", help="Export audit events to a JSON file.")
    p_audit.add_argument("--db", help="Custom SQLite audit DB path.")
    p_audit.add_argument("--json", action="store_true")
    p_audit.set_defaults(func=_cmd_audit)

    # doctor
    p_doc = sub.add_parser("doctor", help="Show local hardware telemetry and optional update check.")
    p_doc.add_argument("--check-update", action="store_true", help="Opt-in check against GitHub Releases.")
    p_doc.set_defaults(func=_cmd_doctor)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
