"""Shared report data shaping (used by the JSON, Markdown and PDF writers)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from app.core.config import settings
from app.models.enums import SEVERITY_ORDER, Severity
from app.models.scan import Finding, Scan


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {severity.value: 0 for severity in SEVERITY_ORDER}
    for finding in findings:
        counts[finding.severity.value] = counts.get(finding.severity.value, 0) + 1
    return counts


def finding_to_dict(finding: Finding) -> dict[str, Any]:
    """Stable finding shape used by the JSON report and the Markdown/PDF writers."""
    return {
        "file_name": finding.file_name,
        "file_type": finding.file_type.value,
        "line_start": finding.line_start,
        "line_end": finding.line_end,
        "severity": finding.severity.value,
        "rule_id": finding.rule_id,
        "title": finding.title,
        "resource": finding.resource,
        "original_code": finding.code_snippet,
        "fixed_code": finding.fixed_code,
        "explanation": finding.explanation,
        "attack_scenario": finding.attack_scenario,
        "fix_explanation": finding.fix_explanation,
        "explanation_source": finding.explanation_source.value,
    }


def scan_to_dict(scan: Scan) -> dict[str, Any]:
    findings = list(scan.findings)
    counts = severity_counts(findings)
    return {
        "report": {
            "generated_by": settings.REPORT_BRAND,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "version": settings.APP_VERSION,
        },
        "scan": {
            "id": scan.id,
            "label": scan.label,
            "status": scan.status.value,
            "created_at": scan.created_at.isoformat(),
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
            "file_count": scan.file_count,
            "scanner_mode": scan.scanner_mode,
            "llm_mode": scan.llm_mode,
            "duration_ms": scan.duration_ms,
            "files": scan.finding_files,
        },
        "summary": {
            "total_findings": len(findings),
            "by_severity": counts,
        },
        "findings": [finding_to_dict(finding) for finding in findings],
    }


def severity_label(severity: Severity | str) -> str:
    return severity if isinstance(severity, str) else severity.value
