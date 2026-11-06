"""ORM models: ``scans`` and ``findings``."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING

from sqlalchemy import (
    DateTime,
    Enum as SAEnum,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base
from app.models.enums import ExplanationSource, FileType, ScanStatus, Severity

if TYPE_CHECKING:  # pragma: no cover
    pass


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Scan(Base):
    """One upload batch: up to N files scanned and enriched together."""

    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    label: Mapped[str] = mapped_column(String(200), nullable=False, default="Untitled scan")
    status: Mapped[ScanStatus] = mapped_column(
        SAEnum(ScanStatus, name="scan_status", native_enum=False, length=16),
        nullable=False,
        default=ScanStatus.PROCESSING,
    )

    file_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_findings: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    critical_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    high_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    medium_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    low_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    info_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    scanner_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="mock")
    llm_mode: Mapped[str] = mapped_column(String(64), nullable=False, default="fallback")
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Why every finding fell back when a live LLM was configured (sanitised,
    # key-free). NULL when the scan produced LLM answers or never ran live.
    llm_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    findings: Mapped[list["Finding"]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="Finding.id",
    )

    __table_args__ = (
        Index("ix_scans_created_at", "created_at"),
        Index("ix_scans_status", "status"),
    )

    @property
    def finding_files(self) -> list[str]:
        """Distinct file names that produced findings (used by the reports)."""
        seen: list[str] = []
        for finding in self.findings:
            if finding.file_name not in seen:
                seen.append(finding.file_name)
        return seen


class Finding(Base):
    """A single scanner finding enriched with an explanation and a suggested fix."""

    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )

    # ---- scanner contract fields (never renamed) ----
    file_name: Mapped[str] = mapped_column(String(255), nullable=False)
    line_start: Mapped[int] = mapped_column(Integer, nullable=False)
    line_end: Mapped[int] = mapped_column(Integer, nullable=False)
    severity: Mapped[Severity] = mapped_column(
        SAEnum(Severity, name="finding_severity", native_enum=False, length=16), nullable=False
    )
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    resource: Mapped[str] = mapped_column(String(300), nullable=False)
    code_snippet: Mapped[str] = mapped_column(Text, nullable=False)  # original_code
    file_type: Mapped[FileType] = mapped_column(
        SAEnum(FileType, name="finding_file_type", native_enum=False, length=16), nullable=False
    )

    # ---- AI enrichment ----
    explanation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    attack_scenario: Mapped[str] = mapped_column(Text, nullable=False, default="")
    fixed_code: Mapped[str] = mapped_column(Text, nullable=False, default="")
    fix_explanation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    explanation_source: Mapped[ExplanationSource] = mapped_column(
        SAEnum(ExplanationSource, name="explanation_source", native_enum=False, length=16),
        nullable=False,
        default=ExplanationSource.FALLBACK,
    )
    snippet_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )

    scan: Mapped[Scan] = relationship(back_populates="findings")

    __table_args__ = (
        Index("ix_findings_severity", "severity"),
        Index("ix_findings_scan_id", "scan_id"),
        Index("ix_findings_rule_id", "rule_id"),
        # Cache lookup index: same rule + same snippet => reuse the explanation.
        Index("ix_findings_cache_key", "rule_id", "snippet_hash"),
    )

    @property
    def original_code(self) -> str:
        """Alias required by the API/report contract ("before" snippet)."""
        return self.code_snippet
