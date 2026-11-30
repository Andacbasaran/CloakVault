"""Zero-dependency cross-platform Clipboard Guard for CloakVault.

Supports macOS (pbpaste/pbcopy), Windows (PowerShell/clip), and Linux (wl-paste/xclip/xsel).
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import time
from typing import Optional

from .engine import RedactionEngine, RedactionMode
from .vault import SessionVault, VaultStore


def _run_capture(cmd: list[str], input_text: Optional[str] = None) -> str:
    proc = subprocess.run(
        cmd,
        input=input_text,
        text=True,
        capture_output=True,
        check=True,
    )
    return proc.stdout


def get_clipboard() -> str:
    """Read current text from the system clipboard."""
    if sys.platform == "darwin":
        return _run_capture(["pbpaste"])
    if sys.platform == "win32":
        return _run_capture(["powershell", "-NoProfile", "-Command", "Get-Clipboard -Raw"])
    # Linux / BSD
    if shutil.which("wl-paste"):
        return _run_capture(["wl-paste", "--no-newline"])
    if shutil.which("xclip"):
        return _run_capture(["xclip", "-selection", "clipboard", "-o"])
    if shutil.which("xsel"):
        return _run_capture(["xsel", "--clipboard", "--output"])
    raise RuntimeError("No clipboard utility found (install wl-clipboard, xclip, or xsel).")


def set_clipboard(text: str) -> None:
    """Write text to the system clipboard."""
    if sys.platform == "darwin":
        _run_capture(["pbcopy"], input_text=text)
        return
    if sys.platform == "win32":
        _run_capture(["clip"], input_text=text)
        return
    if shutil.which("wl-copy"):
        _run_capture(["wl-copy"], input_text=text)
        return
    if shutil.which("xclip"):
        _run_capture(["xclip", "-selection", "clipboard", "-i"], input_text=text)
        return
    if shutil.which("xsel"):
        _run_capture(["xsel", "--clipboard", "--input"], input_text=text)
        return
    raise RuntimeError("No clipboard utility found (install wl-clipboard, xclip, or xsel).")


def mask_clipboard_once(
    engine: RedactionEngine,
    store: VaultStore,
    mode: RedactionMode = RedactionMode.REVERSIBLE,
    passphrase: Optional[str] = None,
) -> tuple[int, Optional[str]]:
    """Mask current clipboard text in place. Returns `(finding_count, session_id)`."""
    original = get_clipboard()
    if not original:
        return 0, None
    vault: Optional[SessionVault] = (
        store.create_session(label="Clipboard Guard") if mode == RedactionMode.REVERSIBLE else None
    )
    res = engine.redact(original, mode=mode, vault=vault)
    if not res.detections:
        return 0, None
    if vault is not None:
        store.save(vault, passphrase=passphrase)
    set_clipboard(res.output_text)
    return len(res.detections), (vault.session_id if vault else None)


def restore_clipboard_once(
    store: VaultStore,
    session_id: str,
    passphrase: Optional[str] = None,
) -> int:
    """Restore placeholders in current clipboard text using `session_id`."""
    masked = get_clipboard()
    vault = store.load(session_id, passphrase=passphrase)
    restored, count = vault.restore(masked)
    if count > 0:
        set_clipboard(restored)
    return count


def watch_clipboard(
    engine: RedactionEngine,
    store: VaultStore,
    mode: RedactionMode = RedactionMode.REVERSIBLE,
    passphrase: Optional[str] = None,
    poll_interval: float = 0.6,
) -> None:
    """Continuously monitor the clipboard and auto-mask any copied sensitive text."""
    vault = store.create_session(label="Clipboard Watch Session") if mode == RedactionMode.REVERSIBLE else None
    last_seen = ""
    print(f"CloakVault Clipboard Guard active (mode={mode.value}, poll={poll_interval}s).")
    if vault is not None:
        print(f"Session ID (for restore): {vault.session_id}")
    print("Copy any sensitive text — it will be masked in place. Press Ctrl+C to stop.")

    try:
        while True:
            try:
                current = get_clipboard()
            except Exception:
                time.sleep(poll_interval)
                continue

            if current and current != last_seen:
                res = engine.redact(current, mode=mode, vault=vault)
                if res.detections:
                    if vault is not None:
                        store.save(vault, passphrase=passphrase)
                    set_clipboard(res.output_text)
                    last_seen = res.output_text
                    types = ", ".join(f"{k}:{v}" for k, v in res.summary_by_type.items())
                    print(f"[masked] {len(res.detections)} findings ({types})")
                else:
                    last_seen = current
            time.sleep(poll_interval)
    except KeyboardInterrupt:
        print("\nStopped CloakVault Clipboard Guard.")
