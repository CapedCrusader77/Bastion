"""Scan orchestration: validate → scan → enrich → persist → serialise."""

from __future__ import annotations

import time
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.core.errors import NotFoundError, ScannerError
from app.core.logging import get_logger
from app.models.enums import ExplanationSource, ScanStatus, Severity
from app.models.scan import Finding, Scan
from app.schemas.scan import SeverityBreakdown
from app.services.llm.enricher import EnrichmentService
from app.services.scanner import UploadedFile, get_scanner
from app.services.scanner.base import fallback_used

logger = get_logger(__name__)

DEFAULT_LABEL = "Untitled scan"


def default_label(files: list[UploadedFile]) -> str:
    """Human friendly scan name derived from the uploaded files."""
    if not files:
        return DEFAULT_LABEL
    if len(files) == 1:
        return files[0].name
    return f"{files[0].name} +{len(files) - 1} more"


def _severity_counts(findings: list[Finding]) -> dict[Severity, int]:
    counts = {severity: 0 for severity in Severity}
    for finding in findings:
        counts[finding.severity] += 1
    return counts


def apply_counts(scan: Scan) -> None:
    """Recompute the denormalised counters from the ORM relationships."""
    counts = _severity_counts(scan.findings)
    scan.total_findings = sum(counts.values())
    scan.critical_count = counts[Severity.CRITICAL]
    scan.high_count = counts[Severity.HIGH]
    scan.medium_count = counts[Severity.MEDIUM]
    scan.low_count = counts[Severity.LOW]
    scan.info_count = counts[Severity.INFO]


async def run_scan(
    db: Session,
    files: list[UploadedFile],
    *,
    label: str | None = None,
    enrichment: EnrichmentService | None = None,
    api_key: str | None = None,
) -> Scan:
    """Execute a full scan and return the persisted ``Scan``.

    ``api_key`` is an optional per-request LLM key (from the UI). When provided it
    overrides the configured key for this scan only and is never persisted.
    """
    started = time.perf_counter()
    scanner = get_scanner()
    enrichment = enrichment or EnrichmentService()
    # Override the provider key for this scan if one was supplied.
    if api_key:
        enrichment.set_api_key(api_key)

    scan = Scan(
        label=(label or default_label(files))[:200],
        status=ScanStatus.PROCESSING,
        file_count=len(files),
        scanner_mode=scanner.mode,
        llm_mode=enrichment.mode_label,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    logger.info(
        "scan_started",
        extra={"fields": {"scan_id": scan.id, "files": len(files), "scanner": scanner.mode}},
    )

    try:
        raw_findings = await scanner.scan(files)
        if fallback_used.get():
            scan.scanner_mode = "fallback"
        # A per-request UI key must actually be used: skip the persisted
        # explanation cache (which may hold old fallback text) so every finding
        # in this scan goes to the user's Gemini key. In-scan dedup still applies.
        enriched = await enrichment.enrich_all(
            raw_findings, db=None if api_key else db
        )

        # Live provider but not a single LLM answer: persist the (key-free)
        # reasons so the results page can explain the fallback instead of
        # showing a misleading "live" chip over zero LLM explanations.
        llm_count = sum(1 for item in enriched if item.source is ExplanationSource.LLM)
        if (
            enrichment.mode_label != "fallback"
            and enriched
            and llm_count == 0
            and enrichment.last_errors
        ):
            scan.llm_error = "; ".join(enrichment.last_errors)[:1000]

        for item in enriched:
            source = item.finding
            payload = item.payload
            scan.findings.append(
                Finding(
                    file_name=source.file_name,
                    file_type=source.file_type,
                    line_start=source.line_start,
                    line_end=source.line_end,
                    severity=source.severity,
                    rule_id=source.rule_id,
                    title=source.title,
                    resource=source.resource,
                    code_snippet=source.code_snippet,
                    explanation=payload.explanation,
                    attack_scenario=payload.attack_scenario,
                    fixed_code=payload.fixed_code,
                    fix_explanation=payload.fix_explanation,
                    explanation_source=item.source,
                    snippet_hash=item.snippet_hash,
                )
            )

        apply_counts(scan)
        scan.status = ScanStatus.COMPLETED
        scan.completed_at = datetime.now(timezone.utc)
        scan.duration_ms = int((time.perf_counter() - started) * 1000)
        db.add(scan)
        db.commit()
        db.refresh(scan)

        logger.info(
            "scan_completed",
            extra={
                "fields": {
                    "scan_id": scan.id,
                    "findings": scan.total_findings,
                    "duration_ms": scan.duration_ms,
                }
            },
        )
        return scan

    except ScannerError as exc:
        _mark_failed(db, scan, exc.message, started)
        raise
    except Exception as exc:  # noqa: BLE001 - convert to a clean 500 for the client
        logger.exception("scan_failed", extra={"fields": {"scan_id": scan.id}})
        _mark_failed(db, scan, "The scan could not be completed.", started)
        from app.core.errors import AppError

        raise AppError("The scan could not be completed.") from exc


def _mark_failed(db: Session, scan: Scan, message: str, started: float) -> None:
    """Persist the failure so the history stays truthful."""
    try:
        db.rollback()
        scan.status = ScanStatus.FAILED
        scan.error_message = message[:1000]
        scan.duration_ms = int((time.perf_counter() - started) * 1000)
        scan.completed_at = datetime.now(timezone.utc)
        db.add(scan)
        db.commit()
    except Exception:  # pragma: no cover - last resort
        logger.exception("scan_failure_persist_failed")
        db.rollback()


# --------------------------------------------------------------------------- reads
def get_scan_or_404(db: Session, scan_id: int) -> Scan:
    scan = db.execute(
        select(Scan).options(selectinload(Scan.findings)).where(Scan.id == scan_id)
    ).scalar_one_or_none()
    if scan is None:
        raise NotFoundError(f"Scan {scan_id} was not found.", code="SCAN_NOT_FOUND")
    return scan


def list_scans(db: Session, page: int, page_size: int) -> tuple[list[Scan], int]:
    total = db.execute(select(func.count(Scan.id))).scalar_one()
    offset = (page - 1) * page_size
    scans = (
        db.execute(
            select(Scan).order_by(Scan.created_at.desc(), Scan.id.desc()).offset(offset).limit(page_size)
        )
        .scalars()
        .all()
    )
    return list(scans), int(total)


def delete_scan(db: Session, scan_id: int) -> None:
    scan = db.execute(select(Scan).where(Scan.id == scan_id)).scalar_one_or_none()
    if scan is None:
        raise NotFoundError(f"Scan {scan_id} was not found.", code="SCAN_NOT_FOUND")
    db.delete(scan)
    db.commit()
    logger.info("scan_deleted", extra={"fields": {"scan_id": scan_id}})


def severity_breakdown(scan: Scan) -> SeverityBreakdown:
    return SeverityBreakdown(
        critical=scan.critical_count,
        high=scan.high_count,
        medium=scan.medium_count,
        low=scan.low_count,
        info=scan.info_count,
    )
