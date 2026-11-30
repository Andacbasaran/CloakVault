"""One-command Git pre-commit secret & PII guard installer."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

_HOOK_MARKER = "# Managed by CloakVault Git Pre-Commit Guard"

_HOOK_SCRIPT_TEMPLATE = """#!/usr/bin/env sh
# Managed by CloakVault Git Pre-Commit Guard
# Blocks commits containing secrets, API keys, IBANs, TCKNs, or PII.
set -e

STAGED_FILES=$(git diff --cached --name-only --diff-filter=ACMR)
if [ -z "$STAGED_FILES" ]; then
  exit 0
fi

CLOAK_BIN="${{CLOAKVAULT_BIN:-{python_exe}}}"
FAILED=0

for f in $STAGED_FILES; do
  if [ -f "$f" ]; then
    if ! "$CLOAK_BIN" -m cloakvault scan "$f" --fail-on-findings; then
      FAILED=1
    fi
  fi
done

if [ "$FAILED" -ne 0 ]; then
  echo ""
  echo "[CloakVault] Commit blocked: sensitive secrets or PII detected in staged files."
  echo "  -> Redact the file or add safe fixtures to .cloakvault.toml allowlist."
  echo "  -> Emergency bypass: git commit --no-verify"
  exit 1
fi
"""


def _resolve_git_hooks_dir(repo_dir: Path) -> Path:
    git_dir = repo_dir.resolve() / ".git"
    if not git_dir.exists():
        raise FileNotFoundError(f"Not a Git repository: {repo_dir} (.git directory not found)")
    hooks_dir = git_dir / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    return hooks_dir


def install_pre_commit_hook(repo_dir: Path, force: bool = False) -> Path:
    """Install CloakVault's pre-commit secret guard into `.git/hooks/pre-commit`."""
    hooks_dir = _resolve_git_hooks_dir(repo_dir)
    hook_path = hooks_dir / "pre-commit"
    if hook_path.exists() and not force:
        existing = hook_path.read_text(encoding="utf-8", errors="replace")
        if _HOOK_MARKER not in existing:
            raise FileExistsError(
                f"Existing pre-commit hook found at {hook_path}. Pass --force to overwrite."
            )

    script = _HOOK_SCRIPT_TEMPLATE.format(python_exe=sys.executable)
    hook_path.write_text(script, encoding="utf-8", newline="\n")
    mode = hook_path.stat().st_mode
    os.chmod(hook_path, mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return hook_path


def uninstall_pre_commit_hook(repo_dir: Path) -> bool:
    """Remove CloakVault's pre-commit hook if managed by CloakVault."""
    hooks_dir = _resolve_git_hooks_dir(repo_dir)
    hook_path = hooks_dir / "pre-commit"
    if not hook_path.exists():
        return False
    content = hook_path.read_text(encoding="utf-8", errors="replace")
    if _HOOK_MARKER not in content:
        raise ValueError(f"{hook_path} is not managed by CloakVault; refusing to delete.")
    hook_path.unlink()
    return True
