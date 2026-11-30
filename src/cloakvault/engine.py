"""Core redaction & reversible masking engine."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from .detectors import Detection, DetectorConfig, scan_text
from .vault import SessionVault


class RedactionMode(str, Enum):
    """How detected sensitive spans are transformed."""

    REVERSIBLE = "reversible"  # [IBAN_1], [PERSON_1], [SECRET_1] — restorable via SessionVault
    DESTRUCTIVE = "destructive"  # [REDACTED] — irreversible
    PARTIAL = "partial"  # Keeps small non-sensitive preview, e.g. TR33••••••••••9012


@dataclass
class RedactionResult:
    """Output of a single redaction/masking operation."""

    output_text: str
    detections: list[Detection]
    mode: RedactionMode
    elapsed_ms: float
    session_id: Optional[str] = None
    replacements: dict[str, str] = field(default_factory=dict)  # placeholder -> masked preview or value count

    @property
    def summary_by_type(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for d in self.detections:
            counts[d.entity_type] = counts.get(d.entity_type, 0) + 1
        return counts

    @property
    def summary_by_category(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for d in self.detections:
            counts[d.category] = counts.get(d.category, 0) + 1
        return counts


def _partial_mask(value: str) -> str:
    if len(value) <= 4:
        return "•" * len(value)
    if len(value) <= 10:
        return value[:2] + "•" * (len(value) - 4) + value[-2:]
    return value[:4] + "•" * min(10, len(value) - 8) + value[-4:]


class RedactionEngine:
    """Orchestrates scanning, masking/redaction, and reversible restoration."""

    def __init__(self, config: Optional[DetectorConfig] = None) -> None:
        self.config = config or DetectorConfig()

    def scan(self, text: str) -> list[Detection]:
        return scan_text(text, self.config)

    def redact(
        self,
        text: str,
        mode: RedactionMode = RedactionMode.REVERSIBLE,
        vault: Optional[SessionVault] = None,
    ) -> RedactionResult:
        t0 = time.perf_counter()
        detections = scan_text(text, self.config)
        if not detections:
            elapsed = (time.perf_counter() - t0) * 1000.0
            return RedactionResult(
                output_text=text,
                detections=[],
                mode=mode,
                elapsed_ms=round(elapsed, 3),
                session_id=vault.session_id if vault else None,
            )

        if mode == RedactionMode.REVERSIBLE and vault is None:
            vault = SessionVault(session_id="ephemeral")

        chunks: list[str] = []
        cursor = 0
        replacements: dict[str, str] = {}

        for det in detections:
            chunks.append(text[cursor : det.start])
            if mode == RedactionMode.REVERSIBLE:
                assert vault is not None
                token = vault.get_or_create_placeholder(det.entity_type, det.value)
                replacements[token] = _partial_mask(det.value)
            elif mode == RedactionMode.DESTRUCTIVE:
                token = f"[REDACTED:{det.entity_type}]"
                replacements[det.entity_type] = token
            else:
                token = _partial_mask(det.value)
                replacements[det.entity_type] = token
            chunks.append(token)
            cursor = det.end

        chunks.append(text[cursor:])
        elapsed = (time.perf_counter() - t0) * 1000.0
        return RedactionResult(
            output_text="".join(chunks),
            detections=detections,
            mode=mode,
            elapsed_ms=round(elapsed, 3),
            session_id=vault.session_id if vault else None,
            replacements=replacements,
        )

    @staticmethod
    def restore(masked_text: str, vault: SessionVault) -> tuple[str, int]:
        return vault.restore(masked_text)
