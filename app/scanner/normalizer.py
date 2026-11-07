"""Normalization engine transforming raw Checkov JSON into the standard API contract."""

from typing import Any, Dict, List, Optional, Union
from app.core.security import sanitize_reported_path
from app.models.request import SeverityLevel
from app.models.response import Finding, ScanResponse, ScanSummary

# Severity hierarchy for threshold filtering
SEVERITY_RANKS = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "UNKNOWN": 0,
}


def normalize_severity(raw_severity: Optional[str]) -> str:
    """Normalize raw scanner severity string to standard level or UNKNOWN."""
    if not raw_severity:
        return SeverityLevel.UNKNOWN.value

    clean = str(raw_severity).strip().upper()
    if clean in SEVERITY_RANKS:
        return clean
    return SeverityLevel.UNKNOWN.value


def normalize_checkov_finding(raw_check: Dict[str, Any], fallback_filename: str) -> Finding:
    """Transform a single Checkov raw check into a normalized Finding model.

    - Extracts rule_id from `check_id`.
    - Normalizes severity or defaults to UNKNOWN.
    - Sanitizes file paths to avoid leaking server filesystem structure.
    - Extracts starting line number from `file_line_range`.
    - Preserves complete original_finding for Person 2's AI remediation module.
    """
    rule_id = raw_check.get("check_id") or "UNKNOWN_RULE"
    raw_severity = raw_check.get("severity")
    severity = normalize_severity(raw_severity)

    # Sanitize file path
    file_path_raw = raw_check.get("file_path") or raw_check.get("file_abs_path") or fallback_filename
    clean_file = sanitize_reported_path(file_path_raw, fallback_filename)

    # Line extraction from [start_line, end_line]
    line_range = raw_check.get("file_line_range")
    line = None
    line_start = 1
    line_end = 1
    if isinstance(line_range, (list, tuple)) and len(line_range) > 0 and isinstance(line_range[0], int):
        line = line_range[0]
        line_start = line
        line_end = line_range[1] if len(line_range) >= 2 and isinstance(line_range[1], int) else line

    # Target resource
    resource = raw_check.get("resource")

    # Title & description
    title = raw_check.get("check_name") or raw_check.get("short_description")
    description = raw_check.get("description") or raw_check.get("guideline") or title

    # Check status
    result_meta = raw_check.get("check_result")
    if isinstance(result_meta, dict):
        check_result = result_meta.get("result", "FAILED")
    else:
        check_result = str(result_meta) if result_meta else "FAILED"

    # Framework detection for file_type
    file_type = "terraform" if fallback_filename.endswith((".tf", ".tfvars")) else "kubernetes"

    return Finding(
        rule_id=rule_id,
        severity=severity,
        file=clean_file,
        line=line,
        resource=resource,
        title=title,
        description=description,
        check_result=check_result,
        scanner="checkov",
        original_finding=raw_check,
        file_name=clean_file,
        line_start=line_start,
        line_end=line_end,
        code_snippet="",
        file_type=file_type,
    )


def normalize_checkov_output(
    raw_output: Union[Dict[str, Any], List[Dict[str, Any]]],
    scan_id: str,
    filename: str,
    framework: str,
    severity_threshold: Optional[SeverityLevel] = None,
    include_passed: bool = False,
) -> ScanResponse:
    """Normalize complete Checkov output (single object or list) into ScanResponse.

    Handles:
    - Single dictionary output vs list of framework outputs.
    - Filtering by severity threshold.
    - Summary calculation across all normalized findings.
    - Capturing parsing or scanner error messages.
    """
    blocks: List[Dict[str, Any]] = []
    if isinstance(raw_output, list):
        blocks = raw_output
    elif isinstance(raw_output, dict):
        blocks = [raw_output]

    all_findings: List[Finding] = []
    errors: List[str] = []

    threshold_rank = SEVERITY_RANKS.get(
        severity_threshold.value if severity_threshold else "UNKNOWN", 0
    )

    for block in blocks:
        results = block.get("results")
        if not results or not isinstance(results, dict):
            # Check for error blocks or parsing errors
            summary = block.get("summary", {})
            if summary.get("parsing_errors", 0) > 0:
                errors.append(f"Scanner noted {summary.get('parsing_errors')} parsing errors.")
            continue

        # Extract failed checks
        failed_checks = results.get("failed_checks") or []
        for raw_check in failed_checks:
            finding = normalize_checkov_finding(raw_check, filename)
            finding_rank = SEVERITY_RANKS.get(finding.severity, 0)
            if severity_threshold is None or finding_rank >= threshold_rank:
                all_findings.append(finding)

        # Optionally include passed checks if requested
        if include_passed:
            passed_checks = results.get("passed_checks") or []
            for raw_check in passed_checks:
                passed_finding = normalize_checkov_finding(raw_check, filename)
                all_findings.append(passed_finding)

    # Compute summary breakdown by severity
    critical_count = sum(1 for f in all_findings if f.severity == "CRITICAL" and f.check_result == "FAILED")
    high_count = sum(1 for f in all_findings if f.severity == "HIGH" and f.check_result == "FAILED")
    medium_count = sum(1 for f in all_findings if f.severity == "MEDIUM" and f.check_result == "FAILED")
    low_count = sum(1 for f in all_findings if f.severity == "LOW" and f.check_result == "FAILED")
    unknown_count = sum(1 for f in all_findings if f.severity == "UNKNOWN" and f.check_result == "FAILED")
    total_count = sum(1 for f in all_findings if f.check_result == "FAILED")

    summary_model = ScanSummary(
        total_findings=total_count,
        critical=critical_count,
        high=high_count,
        medium=medium_count,
        low=low_count,
        unknown=unknown_count,
    )

    return ScanResponse(
        scan_id=scan_id,
        filename=filename,
        framework=framework,
        status="completed",
        summary=summary_model,
        findings=all_findings,
        errors=errors,
    )

