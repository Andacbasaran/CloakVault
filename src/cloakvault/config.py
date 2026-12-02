"""Project-level configuration loader (.cloakvault.toml / .cloakvault.json)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .detectors import CATEGORIES, DetectorConfig

try:
    import tomllib  # Python 3.11+ stdlib
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore


DEFAULT_IGNORE_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    "dist",
    "build",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    ".next",
    "target",
}


@dataclass
class ProjectConfig:
    """Loaded configuration from .cloakvault.toml or .cloakvault.json."""

    enabled_categories: set[str] = field(default_factory=lambda: set(CATEGORIES))
    disabled_types: set[str] = field(default_factory=set)
    custom_entities: dict[str, str] = field(default_factory=dict)
    allowlist: set[str] = field(default_factory=set)
    ignore_paths: set[str] = field(default_factory=lambda: set(DEFAULT_IGNORE_DIRS))
    detect_private_ips: bool = True
    source_path: Optional[Path] = None

    def to_detector_config(
        self,
        override_categories: Optional[set[str]] = None,
        extra_entities: Optional[dict[str, str]] = None,
        extra_allowlist: Optional[set[str]] = None,
        ignore_private_ips: bool = False,
    ) -> DetectorConfig:
        merged_entities = dict(self.custom_entities)
        if extra_entities:
            merged_entities.update(extra_entities)
        merged_allow = set(self.allowlist)
        if extra_allowlist:
            merged_allow.update(extra_allowlist)
        return DetectorConfig(
            enabled_categories=override_categories if override_categories is not None else set(self.enabled_categories),
            disabled_types=set(self.disabled_types),
            custom_entities=merged_entities,
            allowlist=merged_allow,
            detect_private_ips=False if ignore_private_ips else self.detect_private_ips,
        )


def _parse_minimal_toml(text: str) -> dict[str, object]:
    """Minimal zero-dependency TOML subset parser for Python 3.10 fallback."""
    root: dict[str, object] = {}
    current: dict[str, object] = root
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            sec_name = line[1:-1].strip()
            sec: dict[str, object] = {}
            root[sec_name] = sec
            current = sec
            continue
        if "=" not in line:
            continue
        k_raw, v_raw = line.split("=", 1)
        key = k_raw.strip().strip('"').strip("'")
        val_s = v_raw.strip()
        if val_s in ("true", "false"):
            current[key] = val_s == "true"
        elif val_s.startswith("[") and val_s.endswith("]"):
            current[key] = json.loads(val_s)
        elif (val_s.startswith('"') and val_s.endswith('"')) or (val_s.startswith("'") and val_s.endswith("'")):
            current[key] = val_s[1:-1]
        else:
            current[key] = val_s
    return root


def _load_raw_config(path: Path) -> dict[str, object]:
    if path.suffix.lower() == ".json":
        return json.loads(path.read_text(encoding="utf-8"))
    if path.suffix.lower() == ".toml":
        text = path.read_text(encoding="utf-8")
        if tomllib is not None:
            return tomllib.loads(text)
        return _parse_minimal_toml(text)
    raise ValueError(f"Unsupported config format: {path.name}")


def discover_config(start_dir: Optional[Path] = None) -> ProjectConfig:
    """Search upward from `start_dir` (default: cwd) for .cloakvault.toml or .cloakvault.json."""
    base = (start_dir or Path.cwd()).resolve()
    candidates = (".cloakvault.toml", ".cloakvault.json")

    for directory in [base, *base.parents]:
        for name in candidates:
            cfg_path = directory / name
            if cfg_path.is_file():
                return load_config_file(cfg_path)
    return ProjectConfig()


def load_config_file(path: Path) -> ProjectConfig:
    raw = _load_raw_config(path)
    cats = raw.get("enabled_categories")
    enabled_categories = {str(c).upper() for c in cats} if isinstance(cats, list) else set(CATEGORIES)
    disabled = raw.get("disabled_types")
    disabled_types = {str(t).upper() for t in disabled} if isinstance(disabled, list) else set()
    entities = raw.get("custom_entities")
    custom_entities = {str(k): str(v) for k, v in entities.items()} if isinstance(entities, dict) else {}
    allow = raw.get("allowlist")
    allowlist = {str(a) for a in allow} if isinstance(allow, list) else set()
    ignores = raw.get("ignore_paths")
    ignore_paths = set(DEFAULT_IGNORE_DIRS)
    if isinstance(ignores, list):
        ignore_paths.update(str(p) for p in ignores)
    detect_private_ips = bool(raw.get("detect_private_ips", True))

    return ProjectConfig(
        enabled_categories=enabled_categories,
        disabled_types=disabled_types,
        custom_entities=custom_entities,
        allowlist=allowlist,
        ignore_paths=ignore_paths,
        detect_private_ips=detect_private_ips,
        source_path=path,
    )
