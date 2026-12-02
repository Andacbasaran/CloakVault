"""High-precision, checksum-verified PII, financial, network, and secret detectors.

All detection runs 100% locally in pure Python with zero external dependencies.
Structured identifiers (Credit Cards, IBANs, Turkish TCKN) are algorithmically
validated to eliminate false positives.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

CATEGORIES = ("SECRET", "FINANCIAL", "PII", "NETWORK", "CUSTOM")


@dataclass(frozen=True)
class Detection:
    """A single sensitive span detected in text."""

    entity_type: str
    category: str
    value: str
    start: int
    end: int
    confidence: float
    detector: str
    priority: int = 50


@dataclass
class DetectorConfig:
    """Configuration controlling which detectors run."""

    enabled_categories: set[str] = field(default_factory=lambda: set(CATEGORIES))
    disabled_types: set[str] = field(default_factory=set)
    custom_entities: dict[str, str] = field(default_factory=dict)
    allowlist: set[str] = field(default_factory=set)
    detect_private_ips: bool = True
    min_entropy_length: int = 20
    min_entropy_score: float = 3.8


# ---------------------------------------------------------------------------
# Algorithmic Validators (Eliminate False Positives)
# ---------------------------------------------------------------------------


def verify_luhn(raw: str) -> bool:
    """Validate a credit card number using the Luhn checksum."""
    digits = [int(c) for c in raw if c.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    # Reject trivial sequences like 0000... or 1111...
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse = digits[::-1]
    for idx, d in enumerate(reverse):
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def verify_iban(raw: str) -> bool:
    """Validate an IBAN using ISO 13616 MOD-97 checksum."""
    cleaned = re.sub(r"[\s-]+", "", raw).upper()
    if not (15 <= len(cleaned) <= 34):
        return False
    if not re.match(r"^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$", cleaned):
        return False
    # Country-specific length check for major countries (incl. TR=26)
    expected_lengths = {
        "TR": 26,
        "DE": 22,
        "GB": 22,
        "FR": 27,
        "ES": 24,
        "IT": 27,
        "NL": 18,
        "BE": 16,
        "CH": 21,
        "AT": 20,
        "PL": 28,
        "SE": 24,
        "NO": 15,
        "DK": 18,
        "FI": 18,
        "IE": 22,
        "PT": 25,
        "AE": 23,
        "SA": 24,
    }
    country = cleaned[:2]
    if country in expected_lengths and len(cleaned) != expected_lengths[country]:
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    numeric = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    remainder = 0
    for chunk_start in range(0, len(numeric), 7):
        remainder = int(str(remainder) + numeric[chunk_start : chunk_start + 7]) % 97
    return remainder == 1


def verify_tckn(raw: str) -> bool:
    """Validate an 11-digit Turkish Identification Number (TC Kimlik No)."""
    digits = [int(c) for c in raw if c.isdigit()]
    if len(digits) != 11 or digits[0] == 0:
        return False
    odd_sum = sum(digits[0:9:2])  # 1st, 3rd, 5th, 7th, 9th
    even_sum = sum(digits[1:8:2])  # 2nd, 4th, 6th, 8th
    d10 = ((odd_sum * 7) - even_sum) % 10
    if d10 != digits[9]:
        return False
    d11 = sum(digits[:10]) % 10
    return d11 == digits[10]


def verify_ipv4(raw: str) -> bool:
    """Validate an IPv4 address and reject obvious version-like patterns."""
    parts = raw.split(".")
    if len(parts) != 4:
        return False
    try:
        nums = [int(p) for p in parts]
    except ValueError:
        return False
    if any(n < 0 or n > 255 for n in nums):
        return False
    if any(len(p) > 1 and p.startswith("0") for p in parts):
        return False
    return True


def verify_jwt(raw: str) -> bool:
    """Check that a JWT candidate has 3 base64url segments and starts with eyJ."""
    parts = raw.split(".")
    if len(parts) != 3:
        return False
    return parts[0].startswith("eyJ") and len(parts[1]) >= 8 and len(parts[2]) >= 8


def verify_turkish_vkn(raw: str) -> bool:
    """Validate a 10-digit Turkish Tax Identification Number (Vergi Kimlik No)."""
    digits = [int(c) for c in raw if c.isdigit()]
    if len(digits) != 10:
        return False
    total = 0
    for i in range(9):
        tmp = (digits[i] + (9 - i)) % 10
        val = (tmp * (2 ** (9 - i))) % 9
        if tmp != 0 and val == 0:
            val = 9
        total += val
    check = (10 - (total % 10)) % 10
    return check == digits[9]


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


# ---------------------------------------------------------------------------
# Detector Rule Definitions
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _PatternRule:
    entity_type: str
    category: str
    pattern: re.Pattern[str]
    confidence: float
    priority: int
    group: int = 0
    validator: Optional[Callable[[str], bool]] = None


_RULES: tuple[_PatternRule, ...] = (
    # --- SECRETS (Highest priority) ---
    _PatternRule(
        entity_type="PRIVATE_KEY",
        category="SECRET",
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
            r"[\s\S]{20,8192}?"
            r"-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        ),
        confidence=0.99,
        priority=100,
    ),
    _PatternRule(
        entity_type="DB_URI",
        category="SECRET",
        pattern=re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql)"
            r"://[^\s:/@'\"<>]+:[^\s@'\"<>]+@[^\s'\"<>]+"
        ),
        confidence=0.98,
        priority=96,
    ),
    _PatternRule(
        entity_type="OPENAI_KEY",
        category="SECRET",
        pattern=re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b"),
        confidence=0.98,
        priority=95,
    ),
    _PatternRule(
        entity_type="ANTHROPIC_KEY",
        category="SECRET",
        pattern=re.compile(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b"),
        confidence=0.99,
        priority=96,
    ),
    _PatternRule(
        entity_type="GITHUB_TOKEN",
        category="SECRET",
        pattern=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b"),
        confidence=0.99,
        priority=96,
    ),
    _PatternRule(
        entity_type="AWS_ACCESS_KEY",
        category="SECRET",
        pattern=re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
        confidence=0.97,
        priority=95,
    ),
    _PatternRule(
        entity_type="GOOGLE_API_KEY",
        category="SECRET",
        pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        confidence=0.98,
        priority=95,
    ),
    _PatternRule(
        entity_type="STRIPE_KEY",
        category="SECRET",
        pattern=re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[0-9A-Za-z]{20,}\b"),
        confidence=0.98,
        priority=95,
    ),
    _PatternRule(
        entity_type="SLACK_TOKEN",
        category="SECRET",
        pattern=re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b"),
        confidence=0.98,
        priority=95,
    ),
    _PatternRule(
        entity_type="HF_TOKEN",
        category="SECRET",
        pattern=re.compile(r"\bhf_[A-Za-z0-9]{24,}\b"),
        confidence=0.96,
        priority=94,
    ),
    _PatternRule(
        entity_type="PYPI_TOKEN",
        category="SECRET",
        pattern=re.compile(r"\bpypi-AgEI[A-Za-z0-9_-]{30,}\b"),
        confidence=0.99,
        priority=96,
    ),
    _PatternRule(
        entity_type="NPM_TOKEN",
        category="SECRET",
        pattern=re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b"),
        confidence=0.98,
        priority=95,
    ),
    _PatternRule(
        entity_type="SENDGRID_KEY",
        category="SECRET",
        pattern=re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}\b"),
        confidence=0.98,
        priority=95,
    ),
    _PatternRule(
        entity_type="DISCORD_WEBHOOK",
        category="SECRET",
        pattern=re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+"),
        confidence=0.99,
        priority=96,
    ),
    _PatternRule(
        entity_type="TELEGRAM_BOT_TOKEN",
        category="SECRET",
        pattern=re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"),
        confidence=0.95,
        priority=94,
    ),
    _PatternRule(
        entity_type="AZURE_CONN_STRING",
        category="SECRET",
        pattern=re.compile(r"DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[^;\s]+(?:;EndpointSuffix=[^;\s]+)?"),
        confidence=0.99,
        priority=97,
    ),
    _PatternRule(
        entity_type="JWT_TOKEN",
        category="SECRET",
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        confidence=0.97,
        priority=94,
        validator=verify_jwt,
    ),
    _PatternRule(
        entity_type="BEARER_TOKEN",
        category="SECRET",
        pattern=re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{20,})\b"),
        confidence=0.92,
        priority=90,
        group=1,
    ),
    _PatternRule(
        entity_type="ENV_SECRET",
        category="SECRET",
        pattern=re.compile(
            r"(?im)^[\t ]*(?:export\s+)?[A-Z0-9_]*(?:API_KEY|SECRET|PASSWORD|PASSWD|TOKEN|PRIVATE_KEY|ACCESS_KEY|CLIENT_SECRET|AUTH_KEY|DB_PASS)[A-Z0-9_]*[\t ]*[:=][\t ]*[\"']?([^\s\"'#;]{8,})[\"']?"
        ),
        confidence=0.90,
        priority=88,
        group=1,
    ),
    # --- FINANCIAL ---
    _PatternRule(
        entity_type="IBAN",
        category="FINANCIAL",
        pattern=re.compile(r"\b[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){3,7}(?:[\s-]?[A-Z0-9]{1,4})?\b"),
        confidence=0.99,
        priority=92,
        validator=verify_iban,
    ),
    _PatternRule(
        entity_type="CREDIT_CARD",
        category="FINANCIAL",
        pattern=re.compile(r"\b(?:\d{4}[\s-]?){3}\d{1,7}\b|\b\d{13,19}\b"),
        confidence=0.96,
        priority=91,
        validator=verify_luhn,
    ),
    _PatternRule(
        entity_type="ETH_ADDRESS",
        category="FINANCIAL",
        pattern=re.compile(r"\b0x[a-fA-F0-9]{40}\b"),
        confidence=0.88,
        priority=82,
    ),
    _PatternRule(
        entity_type="BTC_ADDRESS",
        category="FINANCIAL",
        pattern=re.compile(r"\b(?:bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"),
        confidence=0.84,
        priority=80,
    ),
    # --- PII ---
    _PatternRule(
        entity_type="EMAIL",
        category="PII",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        confidence=0.98,
        priority=86,
    ),
    _PatternRule(
        entity_type="TCKN",
        category="PII",
        pattern=re.compile(r"(?<!\d)[1-9]\d{10}(?!\d)"),
        confidence=0.95,
        priority=85,
        validator=verify_tckn,
    ),
    _PatternRule(
        entity_type="TURKISH_VKN",
        category="FINANCIAL",
        pattern=re.compile(r"(?i)(?:vkn|vergi\s*(?:no|numarası|kimlik)?)\s*[:=#-]?\s*(\d{10})\b"),
        confidence=0.94,
        priority=85,
        group=1,
        validator=verify_turkish_vkn,
    ),
    _PatternRule(
        entity_type="US_SSN",
        category="PII",
        pattern=re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
        confidence=0.93,
        priority=85,
    ),
    _PatternRule(
        entity_type="PHONE",
        category="PII",
        pattern=re.compile(
            r"(?<!\w)(?:"
            r"\+90[\s.-]?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{2}[\s.-]?\d{2}"
            r"|05\d{2}[\s.-]?\d{3}[\s.-]?\d{2}[\s.-]?\d{2}"
            r"|\+[1-9]\d{0,2}[\s.-]?\(?\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}"
            r"|\(\d{3}\)[\s.-]?\d{3}[\s.-]?\d{4}"
            r")(?!\w)"
        ),
        confidence=0.90,
        priority=80,
    ),
    # --- NETWORK ---
    _PatternRule(
        entity_type="IPV4",
        category="NETWORK",
        pattern=re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)"),
        confidence=0.88,
        priority=70,
        validator=verify_ipv4,
    ),
    _PatternRule(
        entity_type="MAC_ADDRESS",
        category="NETWORK",
        pattern=re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"),
        confidence=0.92,
        priority=72,
    ),
)

_PRIVATE_IP_PREFIXES = ("10.", "127.", "192.168.", "169.254.", "0.0.0.0")


def _is_private_ip(ip: str) -> bool:
    if ip.startswith(_PRIVATE_IP_PREFIXES):
        return True
    if ip.startswith("172."):
        try:
            second = int(ip.split(".")[1])
            return 16 <= second <= 31
        except (ValueError, IndexError):
            return False
    return False


def _turkish_fold_lower(text: str) -> str:
    return text.replace("İ", "i").replace("I", "ı").lower()


def _scan_custom_entities(text: str, custom_entities: dict[str, str]) -> list[Detection]:
    """Match user-supplied entity names (company names, people, project codenames)."""
    if not custom_entities:
        return []
    detections: list[Detection] = []
    # Sort longest first so multi-word names win over single-word substrings
    for term, label in sorted(custom_entities.items(), key=lambda item: len(item[0]), reverse=True):
        clean_term = term.strip()
        if not clean_term:
            continue
        entity_label = re.sub(r"[^A-Za-z0-9_]+", "_", label.strip().upper()) or "CUSTOM"
        pattern = re.compile(r"(?<!\w)" + re.escape(clean_term) + r"(?!\w)", re.IGNORECASE)
        for match in pattern.finditer(text):
            detections.append(
                Detection(
                    entity_type=entity_label,
                    category="CUSTOM",
                    value=match.group(0),
                    start=match.start(),
                    end=match.end(),
                    confidence=1.0,
                    detector="custom_entity",
                    priority=98,
                )
            )
    return detections


def _resolve_overlaps(detections: Iterable[Detection]) -> list[Detection]:
    """Resolve overlapping spans by keeping higher priority, then longer, then earlier."""
    ordered = sorted(
        detections,
        key=lambda d: (-d.priority, -(d.end - d.start), d.start),
    )
    accepted: list[Detection] = []
    for candidate in ordered:
        overlaps = False
        for existing in accepted:
            if candidate.start < existing.end and candidate.end > existing.start:
                overlaps = True
                break
        if not overlaps:
            accepted.append(candidate)
    accepted.sort(key=lambda d: d.start)
    return accepted


def scan_text(text: str, config: Optional[DetectorConfig] = None) -> list[Detection]:
    """Scan text and return non-overlapping, validated detections sorted by position."""
    if not text:
        return []
    cfg = config or DetectorConfig()
    allowlist_folded = {_turkish_fold_lower(item) for item in cfg.allowlist}

    raw_detections: list[Detection] = []

    if "CUSTOM" in cfg.enabled_categories and cfg.custom_entities:
        for det in _scan_custom_entities(text, cfg.custom_entities):
            if _turkish_fold_lower(det.value) not in allowlist_folded:
                raw_detections.append(det)

    for rule in _RULES:
        if rule.category not in cfg.enabled_categories:
            continue
        if rule.entity_type in cfg.disabled_types:
            continue

        for match in rule.pattern.finditer(text):
            start, end = match.span(rule.group)
            value = match.group(rule.group)
            if not value or _turkish_fold_lower(value) in allowlist_folded:
                continue
            if rule.validator is not None and not rule.validator(value):
                continue
            if rule.entity_type == "IPV4" and not cfg.detect_private_ips and _is_private_ip(value):
                continue
            # Avoid false-positive ENV_SECRET on placeholder values like YOUR_API_KEY or <redacted>
            if rule.entity_type == "ENV_SECRET":
                upper_val = value.upper()
                if any(
                    marker in upper_val
                    for marker in ("YOUR_", "REPLACE_", "EXAMPLE", "CHANGEME", "REDACTED", "XXXX", "PLACEHOLDER")
                ):
                    continue
                if value.startswith("[") and value.endswith("]"):
                    continue

            raw_detections.append(
                Detection(
                    entity_type=rule.entity_type,
                    category=rule.category,
                    value=value,
                    start=start,
                    end=end,
                    confidence=rule.confidence,
                    detector=f"rule:{rule.entity_type.lower()}",
                    priority=rule.priority,
                )
            )

    # High-entropy secret assignment fallback (catches unknown custom keys/tokens)
    if "SECRET" in cfg.enabled_categories and "HIGH_ENTROPY_SECRET" not in cfg.disabled_types:
        assign_re = re.compile(
            r"(?im)\b[A-Za-z0-9_]*(?:key|secret|token|auth|credential|passwd|password|apikey)[A-Za-z0-9_]*[\"']?\s*[:=]\s*[\"']([A-Za-z0-9+/=._-]{20,128})[\"']"
        )
        for match in assign_re.finditer(text):
            val = match.group(1)
            if _turkish_fold_lower(val) in allowlist_folded:
                continue
            if len(val) >= cfg.min_entropy_length and shannon_entropy(val) >= cfg.min_entropy_score:
                raw_detections.append(
                    Detection(
                        entity_type="HIGH_ENTROPY_SECRET",
                        category="SECRET",
                        value=val,
                        start=match.start(1),
                        end=match.end(1),
                        confidence=0.87,
                        detector="entropy:shannon",
                        priority=84,
                    )
                )

    return _resolve_overlaps(raw_detections)
