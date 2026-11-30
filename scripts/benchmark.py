"""Performance benchmark runner for CloakVault."""

from __future__ import annotations

import json
import platform
import statistics
import time
from pathlib import Path

from cloakvault.detectors import DetectorConfig
from cloakvault.engine import RedactionEngine, RedactionMode
from cloakvault.vault import SessionVault, decrypt_payload, encrypt_payload


def run_benchmarks() -> dict[str, object]:
    sample_block = (
        "Customer: Acme Corp | Contact: ahmet.yilmaz@acmecorp.example | Phone: +90 532 555 44 33\n"
        "TCKN: 10000000146 | IBAN: TR33 0006 1005 1978 6457 8413 26\n"
        "OPENAI_API_KEY=sk-proj-abc1234567890XYZ9876543210abcdef\n"
        "DATABASE_URL=postgres://admin:S3cr3tP@ss99@10.24.18.9:5432/prod_db\n"
        "Card: 4532 0151 1283 0366 | IP: 192.168.1.42\n"
    )
    large_doc = sample_block * 200  # ~65 KB realistic contract/log dump
    engine = RedactionEngine(DetectorConfig(custom_entities={"Acme Corp": "COMPANY"}))

    # 1. Single prompt (~330 bytes) reversible mask latency
    prompt_latencies: list[float] = []
    for _ in range(100):
        t0 = time.perf_counter()
        vault = SessionVault(session_id="bench")
        engine.redact(sample_block, mode=RedactionMode.REVERSIBLE, vault=vault)
        prompt_latencies.append((time.perf_counter() - t0) * 1000.0)

    # 2. Large document (~65 KB) throughput
    doc_latencies: list[float] = []
    for _ in range(15):
        t0 = time.perf_counter()
        vault = SessionVault(session_id="bench_doc")
        res = engine.redact(large_doc, mode=RedactionMode.REVERSIBLE, vault=vault)
        doc_latencies.append((time.perf_counter() - t0) * 1000.0)

    # 3. Restore latency on ~65 KB document
    restore_latencies: list[float] = []
    for _ in range(30):
        t0 = time.perf_counter()
        vault.restore(res.output_text)
        restore_latencies.append((time.perf_counter() - t0) * 1000.0)

    # 4. PBKDF2-HMAC-SHA256 encrypted vault roundtrip
    payload = json.dumps(vault.to_mapping_dict()).encode("utf-8")
    t0 = time.perf_counter()
    blob = encrypt_payload(payload, "benchmark-passphrase")
    enc_ms = (time.perf_counter() - t0) * 1000.0
    t0 = time.perf_counter()
    decrypt_payload(blob, "benchmark-passphrase")
    dec_ms = (time.perf_counter() - t0) * 1000.0

    doc_mb = len(large_doc.encode("utf-8")) / (1024 * 1024)
    p50_doc_s = statistics.median(doc_latencies) / 1000.0

    return {
        "platform": platform.platform(),
        "python": platform.python_version(),
        "prompt_mask_p50_ms": round(statistics.median(prompt_latencies), 3),
        "prompt_mask_p95_ms": round(sorted(prompt_latencies)[int(len(prompt_latencies) * 0.95)], 3),
        "large_doc_kb": round(len(large_doc.encode("utf-8")) / 1024.0, 1),
        "large_doc_findings": len(res.detections),
        "large_doc_mask_p50_ms": round(statistics.median(doc_latencies), 3),
        "throughput_mb_per_sec": round(doc_mb / p50_doc_s, 2) if p50_doc_s > 0 else 0.0,
        "restore_p50_ms": round(statistics.median(restore_latencies), 3),
        "vault_encrypt_ms": round(enc_ms, 2),
        "vault_decrypt_ms": round(dec_ms, 2),
    }


if __name__ == "__main__":
    results = run_benchmarks()
    out_path = Path(__file__).resolve().parent.parent / "benchmark_results.json"
    out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=2))
