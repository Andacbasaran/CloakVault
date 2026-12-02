"""SQLite WAL + FTS5 audit log and vault index with Turkish diacritic folding.

Provides sub-millisecond full-text search across past redaction audits and
session metadata without external database servers.
"""

from __future__ import annotations

from contextlib import closing
import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Optional

_TR_FOLD_TABLE = str.maketrans(
    {
        "ç": "c",
        "Ç": "c",
        "ğ": "g",
        "Ğ": "g",
        "ı": "i",
        "İ": "i",
        "ö": "o",
        "Ö": "o",
        "ş": "s",
        "Ş": "s",
        "ü": "u",
        "Ü": "u",
    }
)


def fold_turkish(text: str) -> str:
    """Fold Turkish diacritics and lowercase for accent-insensitive FTS5 search."""
    return text.translate(_TR_FOLD_TABLE).lower()


class AuditDatabase:
    """Embedded SQLite WAL + FTS5 store for redaction events and metrics."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else Path.home() / ".cloakvault" / "audit.db"
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_schema(self) -> None:
        with closing(self._connect()) as conn:
            with conn:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS audit_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        created_at REAL NOT NULL,
                        source TEXT NOT NULL,
                        action TEXT NOT NULL,
                        mode TEXT NOT NULL,
                        session_id TEXT,
                        finding_count INTEGER NOT NULL DEFAULT 0,
                        elapsed_ms REAL NOT NULL DEFAULT 0.0,
                        summary_json TEXT NOT NULL DEFAULT '{}',
                        notes TEXT NOT NULL DEFAULT ''
                    );

                    CREATE VIRTUAL TABLE IF NOT EXISTS audit_fts USING fts5(
                        source_folded,
                        action,
                        mode,
                        session_id,
                        summary_folded,
                        notes_folded,
                        content=''
                    );
                    """
                )

    def record_event(
        self,
        source: str,
        action: str,
        mode: str,
        finding_count: int,
        elapsed_ms: float = 0.0,
        session_id: Optional[str] = None,
        summary_by_type: Optional[dict[str, int]] = None,
        notes: str = "",
    ) -> int:
        now = time.time()
        summary_json = json.dumps(summary_by_type or {}, ensure_ascii=False)
        with closing(self._connect()) as conn:
            with conn:
                cur = conn.execute(
                    """
                    INSERT INTO audit_events
                        (created_at, source, action, mode, session_id, finding_count, elapsed_ms, summary_json, notes)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (now, source, action, mode, session_id, finding_count, elapsed_ms, summary_json, notes),
                )
                rowid = int(cur.lastrowid or 0)
                conn.execute(
                    """
                    INSERT INTO audit_fts
                        (rowid, source_folded, action, mode, session_id, summary_folded, notes_folded)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rowid,
                        fold_turkish(source),
                        action.lower(),
                        mode.lower(),
                        (session_id or "").lower(),
                        fold_turkish(summary_json),
                        fold_turkish(notes),
                    ),
                )
                return rowid

    def search(self, query: str = "", limit: int = 50) -> list[dict[str, Any]]:
        """Full-text search audit history with Turkish diacritic folding."""
        with closing(self._connect()) as conn:
            q = fold_turkish(query.strip())
            if not q:
                rows = conn.execute(
                    "SELECT * FROM audit_events ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            else:
                tokens = [t for t in q.split() if t]
                fts_query = " AND ".join(f'"{t.replace(chr(34), "")}"*' for t in tokens)
                rows = conn.execute(
                    """
                    SELECT e.*
                    FROM audit_fts f
                    JOIN audit_events e ON e.id = f.rowid
                    WHERE audit_fts MATCH ?
                    ORDER BY e.id DESC
                    LIMIT ?
                    """,
                    (fts_query, limit),
                ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "created_at": float(r["created_at"]),
                "source": str(r["source"]),
                "action": str(r["action"]),
                "mode": str(r["mode"]),
                "session_id": r["session_id"],
                "finding_count": int(r["finding_count"]),
                "elapsed_ms": float(r["elapsed_ms"]),
                "summary": json.loads(r["summary_json"] or "{}"),
                "notes": str(r["notes"]),
            }
            for r in rows
        ]

    def stats(self) -> dict[str, Any]:
        with closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_events,
                    COALESCE(SUM(finding_count), 0) AS total_findings,
                    COALESCE(AVG(elapsed_ms), 0.0) AS avg_elapsed_ms
                FROM audit_events
                """
            ).fetchone()
        return {
            "total_events": int(row["total_events"]) if row else 0,
            "total_findings": int(row["total_findings"]) if row else 0,
            "avg_elapsed_ms": round(float(row["avg_elapsed_ms"]), 3) if row else 0.0,
        }

    def export_json(self, limit: int = 500) -> str:
        return json.dumps(self.search("", limit=limit), ensure_ascii=False, indent=2)
