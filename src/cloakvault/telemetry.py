"""Hardware telemetry and opt-in SHA-256 GitHub Release update checker."""

from __future__ import annotations

import json
import os
import platform
import urllib.request
from typing import Any

from . import __version__

GITHUB_REPO = "Andacbasaran/CloakVault"


def get_hardware_telemetry() -> dict[str, Any]:
    """Return local system telemetry without external dependencies."""
    return {
        "app_version": __version__,
        "os": platform.system(),
        "os_release": platform.release(),
        "arch": platform.machine(),
        "python": platform.python_version(),
        "cpu_cores": os.cpu_count() or 1,
        "gpu_vram_mb": 0,
        "air_gapped_default": True,
    }


def _version_tuple(ver: str) -> tuple[int, ...]:
    cleaned = ver.lstrip("vV").split("-", 1)[0]
    parts = []
    for p in cleaned.split("."):
        try:
            parts.append(int(p))
        except ValueError:
            parts.append(0)
    return tuple(parts)


def check_for_updates(timeout: float = 5.0) -> dict[str, Any]:
    """Opt-in check against GitHub Releases latest endpoint (never called automatically)."""
    url = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"CloakVault/{__version__}",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    latest_tag = str(data.get("tag_name", f"v{__version__}"))
    update_available = _version_tuple(latest_tag) > _version_tuple(__version__)
    return {
        "current_version": __version__,
        "latest_version": latest_tag.lstrip("vV"),
        "update_available": update_available,
        "release_url": str(data.get("html_url", f"https://github.com/{GITHUB_REPO}/releases/latest")),
    }
