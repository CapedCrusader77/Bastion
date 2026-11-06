"""Shared enums used by the ORM, the schemas and the services."""

from __future__ import annotations

from enum import Enum


class Severity(str, Enum):
    """Ordered from most to least urgent."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)


class FileType(str, Enum):
    TERRAFORM = "terraform"
    KUBERNETES = "kubernetes"


class ScanStatus(str, Enum):
    PROCESSING = "processing"
    COMPLETED = "completed"
    FAILED = "failed"


class ExplanationSource(str, Enum):
    LLM = "llm"
    CACHE = "cache"
    FALLBACK = "fallback"
