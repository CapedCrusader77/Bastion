"""Schemas for scans, uploads, pagination and stats."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, computed_field

from app.models.enums import ScanStatus, Severity
from app.schemas.finding import FindingOut


class SeverityBreakdown(BaseModel):
    """Severity counts, JSON keys are always present (0 when absent)."""

    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0

    @computed_field  # type: ignore[prop-decorator]
    @property
    def total(self) -> int:
        return self.critical + self.high + self.medium + self.low + self.info

    @classmethod
    def from_counts(cls, counts: dict[Severity, int]) -> "SeverityBreakdown":
        get = lambda sev: int(counts.get(sev, 0))  # noqa: E731
        return cls(
            critical=get(Severity.CRITICAL),
            high=get(Severity.HIGH),
            medium=get(Severity.MEDIUM),
            low=get(Severity.LOW),
            info=get(Severity.INFO),
        )


class ScanSummary(BaseModel):
    """Row in the history table."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    label: str
    status: ScanStatus
    file_count: int
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    scanner_mode: str
    llm_mode: str
    duration_ms: int
    error_message: str | None = None
    llm_error: str | None = None
    created_at: datetime
    completed_at: datetime | None = None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def severity(self) -> SeverityBreakdown:
        return SeverityBreakdown(
            critical=self.critical_count,
            high=self.high_count,
            medium=self.medium_count,
            low=self.low_count,
            info=self.info_count,
        )


class ScanDetail(ScanSummary):
    """Scan plus every enriched finding."""

    findings: list[FindingOut] = []
    files: list[str] = []


class ScanListResponse(BaseModel):
    items: list[ScanSummary]
    total: int
    page: int
    page_size: int
    pages: int


class TrendPoint(BaseModel):
    scan_id: int
    created_at: datetime
    label: str
    critical: int
    high: int
    medium: int
    low: int
    info: int
    total: int


class RuleCount(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    count: int


class StatsTotals(BaseModel):
    scans: int
    findings: int
    files_scanned: int
    critical: int
    high: int
    medium: int
    low: int
    info: int
    average_findings_per_scan: float


class StatsResponse(BaseModel):
    totals: StatsTotals
    severity: dict[Severity, int]
    trend: list[TrendPoint]
    top_rules: list[RuleCount]


class DeleteResponse(BaseModel):
    id: int
    deleted: bool = True


class HealthResponse(BaseModel):
    status: str
    database: str
    scanner_mode: str
    llm: str
    version: str
