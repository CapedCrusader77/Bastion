"""``/api/stats`` endpoint: severity totals, per-scan trend and top rules."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.enums import SEVERITY_ORDER, ScanStatus, Severity
from app.models.scan import Finding, Scan
from app.schemas.scan import RuleCount, StatsResponse, StatsTotals, TrendPoint

router = APIRouter(prefix="", tags=["stats"])

# Rank used to pick the *worst* severity per rule without a second query.
_SEVERITY_RANK = case(
    *[(Finding.severity == severity, index) for index, severity in enumerate(SEVERITY_ORDER)],
    else_=len(SEVERITY_ORDER),
)
_RANK_TO_SEVERITY = {index: severity for index, severity in enumerate(SEVERITY_ORDER)}


@router.get("/stats", response_model=StatsResponse, summary="Aggregated dashboard statistics")
def read_stats(
    trend_limit: int = Query(default=20, ge=1, le=100, description="How many scans the trend shows"),
    db: Session = Depends(get_db),
) -> StatsResponse:
    # ---- severity totals (single grouped query) ----
    severity_rows = db.execute(
        select(Finding.severity, func.count(Finding.id)).group_by(Finding.severity)
    ).all()
    severity_map: dict[str, int] = {severity.value: 0 for severity in SEVERITY_ORDER}
    for severity, count in severity_rows:
        key = severity.value if hasattr(severity, "value") else str(severity)
        severity_map[key] = int(count)

    scan_count = int(db.execute(select(func.count(Scan.id))).scalar_one())
    total_findings = sum(severity_map.values())
    files_scanned = int(
        db.execute(
            select(func.coalesce(func.sum(Scan.file_count), 0)).where(
                Scan.status == ScanStatus.COMPLETED
            )
        ).scalar_one()
    )

    totals = StatsTotals(
        scans=scan_count,
        findings=total_findings,
        files_scanned=files_scanned,
        critical=severity_map[Severity.CRITICAL.value],
        high=severity_map[Severity.HIGH.value],
        medium=severity_map[Severity.MEDIUM.value],
        low=severity_map[Severity.LOW.value],
        info=severity_map[Severity.INFO.value],
        average_findings_per_scan=round(total_findings / scan_count, 2) if scan_count else 0.0,
    )

    # ---- trend: oldest → newest so the line chart reads left to right ----
    recent = (
        db.execute(
            select(Scan).order_by(Scan.created_at.desc(), Scan.id.desc()).limit(trend_limit)
        )
        .scalars()
        .all()
    )
    trend = [
        TrendPoint(
            scan_id=scan.id,
            created_at=scan.created_at,
            label=scan.label,
            critical=scan.critical_count,
            high=scan.high_count,
            medium=scan.medium_count,
            low=scan.low_count,
            info=scan.info_count,
            total=scan.total_findings,
        )
        for scan in reversed(list(recent))
    ]

    # ---- top rules (one query, no N+1) ----
    rule_rows = db.execute(
        select(
            Finding.rule_id,
            func.min(Finding.title),
            func.count(Finding.id).label("hit_count"),
            func.min(_SEVERITY_RANK).label("worst_rank"),
        )
        .group_by(Finding.rule_id)
        .order_by(func.count(Finding.id).desc(), Finding.rule_id)
        .limit(8)
    ).all()

    top_rules = [
        RuleCount(
            rule_id=rule_id,
            title=title,
            severity=_RANK_TO_SEVERITY.get(int(worst_rank or 0), Severity.MEDIUM),
            count=int(hit_count),
        )
        for rule_id, title, hit_count, worst_rank in rule_rows
    ]

    return StatsResponse(
        totals=totals,
        severity={Severity(key): value for key, value in severity_map.items()},
        trend=trend,
        top_rules=top_rules,
    )
