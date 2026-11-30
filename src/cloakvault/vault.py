"""Local encrypted/plaintext session vault for reversible AI masking.

Uses pure Python stdlib cryptography (PBKDF2-HMAC-SHA256 key derivation +
HMAC-SHA256 authenticated CTR keystream) so optional passphrase encryption
works everywhere with zero external packages.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

_KDF_ITERATIONS = 200_000


def _derive_keys(passphrase: str, salt: bytes) -> tuple[bytes, bytes]:
    material = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, _KDF_ITERATIONS, dklen=64)
    return material[:32], material[32:]


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(enc_key, nonce + counter.to_bytes(8, "big"), hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def encrypt_payload(plaintext: bytes, passphrase: str) -> dict[str, str]:
    """Encrypt bytes with PBKDF2-HMAC-SHA256 + authenticated CTR stream cipher."""
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    enc_key, mac_key = _derive_keys(passphrase, salt)
    stream = _keystream(enc_key, nonce, len(plaintext))
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream))
    tag = hmac.new(mac_key, salt + nonce + ciphertext, hashlib.sha256).digest()
    return {
        "alg": "PBKDF2-HMAC-SHA256-CTR",
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }


def decrypt_payload(blob: dict[str, str], passphrase: str) -> bytes:
    """Verify HMAC tag and decrypt payload; raises ValueError on bad passphrase."""
    salt = base64.b64decode(blob["salt"])
    nonce = base64.b64decode(blob["nonce"])
    tag = base64.b64decode(blob["tag"])
    ciphertext = base64.b64decode(blob["ciphertext"])
    enc_key, mac_key = _derive_keys(passphrase, salt)
    expected_tag = hmac.new(mac_key, salt + nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Invalid vault passphrase or corrupted vault file.")
    stream = _keystream(enc_key, nonce, len(ciphertext))
    return bytes(a ^ b for a, b in zip(ciphertext, stream))


@dataclass
class SessionVault:
    """Mapping between placeholders and original sensitive values for one session."""

    session_id: str
    created_at: float = field(default_factory=time.time)
    expires_at: Optional[float] = None
    label: str = ""
    placeholder_to_value: dict[str, str] = field(default_factory=dict)
    value_to_placeholder: dict[str, str] = field(default_factory=dict)
    counters: dict[str, int] = field(default_factory=dict)
    encrypted: bool = False

    def get_or_create_placeholder(self, entity_type: str, value: str) -> str:
        """Return a deterministic placeholder for `value` within this session."""
        existing = self.value_to_placeholder.get(value)
        if existing is not None:
            return existing
        next_idx = self.counters.get(entity_type, 0) + 1
        self.counters[entity_type] = next_idx
        placeholder = f"[{entity_type}_{next_idx}]"
        self.placeholder_to_value[placeholder] = value
        self.value_to_placeholder[value] = placeholder
        return placeholder

    def restore(self, masked_text: str) -> tuple[str, int]:
        """Restore placeholders back to their original values.

        Returns `(restored_text, replacement_count)`.
        """
        if not masked_text or not self.placeholder_to_value:
            return masked_text, 0
        restored = masked_text
        total_replacements = 0
        # Sort longest placeholder first to avoid partial prefix replacement
        for placeholder in sorted(self.placeholder_to_value.keys(), key=len, reverse=True):
            count = restored.count(placeholder)
            if count:
                restored = restored.replace(placeholder, self.placeholder_to_value[placeholder])
                total_replacements += count
        return restored, total_replacements

    def is_expired(self, now: Optional[float] = None) -> bool:
        if self.expires_at is None:
            return False
        return (now if now is not None else time.time()) > self.expires_at

    def to_mapping_dict(self) -> dict[str, object]:
        return {
            "placeholder_to_value": self.placeholder_to_value,
            "value_to_placeholder": self.value_to_placeholder,
            "counters": self.counters,
        }


class VaultStore:
    """Manages local session vaults stored on disk with strict 0o600 permissions."""

    def __init__(self, base_dir: Optional[Path] = None) -> None:
        self.base_dir = Path(base_dir) if base_dir is not None else Path.home() / ".cloakvault" / "vaults"
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def _path_for(self, session_id: str) -> Path:
        safe_id = "".join(ch for ch in session_id if ch.isalnum() or ch in ("-", "_"))
        if not safe_id:
            raise ValueError("Invalid session_id.")
        return self.base_dir / f"{safe_id}.vault.json"

    def create_session(self, label: str = "", ttl_seconds: Optional[int] = 86400) -> SessionVault:
        now = time.time()
        session_id = f"cv_{time.strftime('%Y%m%d_%H%M%S', time.localtime(now))}_{secrets.token_hex(3)}"
        expires_at = (now + ttl_seconds) if ttl_seconds and ttl_seconds > 0 else None
        return SessionVault(
            session_id=session_id,
            created_at=now,
            expires_at=expires_at,
            label=label,
        )

    def save(self, vault: SessionVault, passphrase: Optional[str] = None) -> Path:
        path = self._path_for(vault.session_id)
        mapping_bytes = json.dumps(vault.to_mapping_dict(), ensure_ascii=False).encode("utf-8")

        envelope: dict[str, object] = {
            "version": 1,
            "session_id": vault.session_id,
            "label": vault.label,
            "created_at": vault.created_at,
            "expires_at": vault.expires_at,
            "entity_count": len(vault.placeholder_to_value),
            "encrypted": bool(passphrase),
        }
        if passphrase:
            vault.encrypted = True
            envelope["payload"] = encrypt_payload(mapping_bytes, passphrase)
        else:
            vault.encrypted = False
            envelope["mapping"] = vault.to_mapping_dict()

        serialized = json.dumps(envelope, ensure_ascii=False, indent=2)
        path.write_text(serialized, encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return path

    def load(self, session_id: str, passphrase: Optional[str] = None) -> SessionVault:
        path = self._path_for(session_id)
        if not path.exists():
            raise FileNotFoundError(f"Vault session '{session_id}' not found.")
        envelope = json.loads(path.read_text(encoding="utf-8"))
        encrypted = bool(envelope.get("encrypted", False))
        if encrypted:
            if not passphrase:
                raise ValueError(f"Vault session '{session_id}' is encrypted; passphrase required.")
            raw = decrypt_payload(envelope["payload"], passphrase)
            mapping = json.loads(raw.decode("utf-8"))
        else:
            mapping = envelope.get("mapping", {})

        return SessionVault(
            session_id=envelope["session_id"],
            created_at=float(envelope.get("created_at", 0.0)),
            expires_at=envelope.get("expires_at"),
            label=str(envelope.get("label", "")),
            placeholder_to_value=dict(mapping.get("placeholder_to_value", {})),
            value_to_placeholder=dict(mapping.get("value_to_placeholder", {})),
            counters=dict(mapping.get("counters", {})),
            encrypted=encrypted,
        )

    def list_sessions(self) -> list[dict[str, object]]:
        sessions: list[dict[str, object]] = []
        now = time.time()
        for path in sorted(self.base_dir.glob("*.vault.json"), reverse=True):
            try:
                env = json.loads(path.read_text(encoding="utf-8"))
                expires_at = env.get("expires_at")
                sessions.append(
                    {
                        "session_id": env.get("session_id", path.stem),
                        "label": env.get("label", ""),
                        "created_at": env.get("created_at", 0.0),
                        "expires_at": expires_at,
                        "expired": bool(expires_at is not None and now > float(expires_at)),
                        "entity_count": int(env.get("entity_count", 0)),
                        "encrypted": bool(env.get("encrypted", False)),
                    }
                )
            except Exception:
                continue
        return sessions

    def delete(self, session_id: str) -> bool:
        path = self._path_for(session_id)
        if path.exists():
            path.unlink()
            return True
        return False

    def purge_expired(self) -> int:
        removed = 0
        now = time.time()
        for path in list(self.base_dir.glob("*.vault.json")):
            try:
                env = json.loads(path.read_text(encoding="utf-8"))
                expires_at = env.get("expires_at")
                if expires_at is not None and now > float(expires_at):
                    path.unlink()
                    removed += 1
            except Exception:
                continue
        return removed

    def purge_all(self) -> int:
        removed = 0
        for path in list(self.base_dir.glob("*.vault.json")):
            path.unlink()
            removed += 1
        return removed
