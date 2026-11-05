"""Unit tests for Checkov finding normalization and response formatting."""

from app.models.request import SeverityLevel
from app.scanner.normalizer import (
    normalize_checkov_finding,
    normalize_checkov_output,
    normalize_severity,
)


def test_normalize_severity():
    """Verify severity string normalization and UNKNOWN fallback."""
    assert normalize_severity("CRITICAL") == "CRITICAL"
    assert normalize_severity("high") == "HIGH"
    assert normalize_severity("MEDIUM") == "MEDIUM"
    assert normalize_severity("low") == "LOW"
    assert normalize_severity(None) == "UNKNOWN"
    assert normalize_severity("INVALID_SEVERITY") == "UNKNOWN"
    assert normalize_severity("") == "UNKNOWN"


def test_normalize_finding_fields(sample_mock_checkov_output):
    """Verify all required finding fields are correctly extracted and normalized."""
    raw_check = sample_mock_checkov_output["results"]["failed_checks"][0]
    finding = normalize_checkov_finding(raw_check, fallback_filename="main.tf")

    assert finding.rule_id == "CKV_AWS_20"
    assert finding.severity == "HIGH"
    assert finding.file == "main.tf"  # Server path /tmp/test_dir/ stripped
    assert finding.line == 15
    assert finding.resource == "aws_s3_bucket.public_bucket"
    assert "S3 Bucket has an ACL defined" in finding.title
    assert "Public read ACL allows unrestricted anonymous download" in finding.description
    assert finding.check_result == "FAILED"
    assert finding.scanner == "checkov"
    assert finding.original_finding is not None
    assert finding.original_finding["check_id"] == "CKV_AWS_20"


def test_normalize_output_summary_and_counts(sample_mock_checkov_output):
    """Verify summary breakdown accurately totals findings by severity."""
    response = normalize_checkov_output(
        raw_output=sample_mock_checkov_output,
        scan_id="scan_123",
        filename="main.tf",
        framework="terraform",
    )

    assert response.scan_id == "scan_123"
    assert response.filename == "main.tf"
    assert response.framework == "terraform"
    assert response.status == "completed"

    # 1 HIGH and 1 UNKNOWN (from None severity)
    assert response.summary.total_findings == 2
    assert response.summary.high == 1
    assert response.summary.unknown == 1
    assert response.summary.critical == 0
    assert response.summary.medium == 0
    assert response.summary.low == 0

    assert len(response.findings) == 2


def test_severity_threshold_filtering(sample_mock_checkov_output):
    """Verify severity threshold filtering excludes lower-severity findings."""
    # Filter for HIGH or above (should keep CKV_AWS_20, exclude UNKNOWN)
    high_response = normalize_checkov_output(
        raw_output=sample_mock_checkov_output,
        scan_id="scan_high",
        filename="main.tf",
        framework="terraform",
        severity_threshold=SeverityLevel.HIGH,
    )

    assert len(high_response.findings) == 1
    assert high_response.findings[0].rule_id == "CKV_AWS_20"
    assert high_response.findings[0].severity == "HIGH"


def test_include_passed_checks(sample_mock_checkov_output):
    """Verify passed checks are included when explicitly requested."""
    response = normalize_checkov_output(
        raw_output=sample_mock_checkov_output,
        scan_id="scan_all",
        filename="main.tf",
        framework="terraform",
        include_passed=True,
    )

    assert len(response.findings) == 3  # 2 failed + 1 passed
    passed = [f for f in response.findings if f.check_result == "PASSED"]
    assert len(passed) == 1
    assert passed[0].rule_id == "CKV_AWS_21"


def test_normalize_list_output(sample_mock_checkov_output):
    """Verify normalization when scanner returns a list of result objects."""
    list_output = [sample_mock_checkov_output, sample_mock_checkov_output]
    response = normalize_checkov_output(
        raw_output=list_output,
        scan_id="scan_list",
        filename="multi.tf",
        framework="terraform",
    )

    assert response.summary.total_findings == 4
    assert len(response.findings) == 4

