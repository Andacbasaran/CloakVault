"""CloakVault — 100% local, reversible AI privacy shield & true document redactor."""

from .detectors import Detection, DetectorConfig, scan_text
from .engine import RedactionEngine, RedactionMode, RedactionResult
from .vault import SessionVault, VaultStore

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "Detection",
    "DetectorConfig",
    "RedactionEngine",
    "RedactionMode",
    "RedactionResult",
    "SessionVault",
    "VaultStore",
    "scan_text",
]
