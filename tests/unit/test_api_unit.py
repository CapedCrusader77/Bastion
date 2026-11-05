"""Unit tests for FastAPI endpoints with mocked scanner engine."""

from unittest.mock import AsyncMock, patch
from app.core.exceptions import ScanTimeoutError, ScannerExecutionError
from app.models.response import Finding, ScanResponse, ScanSummary


def test_health_check(client):
    """Verify GET /api/health returns 200 and operational status."""
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["scanner_available"] is True
    assert "terraform" in data["supported_frameworks"]
    assert "kubernetes" in data["supported_frameworks"]


def test_get_rules_catalog(client):
    """Verify GET /api/rules returns scanner capabilities and rules."""
    response = client.get("/api/rules")
    assert response.status_code == 200
    data = response.json()
    assert data["scanner"] == "checkov"
    assert len(data["sample_rules"]) > 0

    # Test filtering by framework
    tf_response = client.get("/api/rules?framework=terraform")
    assert tf_response.status_code == 200
    tf_data = tf_response.json()
    for rule in tf_data["sample_rules"]:
        assert rule["framework"] == "terraform"


def test_scan_rejects_unsupported_extension(client):
    """Verify uploading an unsupported file extension returns 400."""
    response = client.post(
        "/api/scan",
        files={"file": ("malicious.exe", b"MZbinarycontent", "application/octet-stream")},
    )
    assert response.status_code == 400
    assert "Unsupported file extension" in response.json()["detail"]


def test_scan_rejects_empty_file(client):
    """Verify uploading a 0-byte file returns 400."""
    response = client.post(
        "/api/scan",
        files={"file": ("empty.tf", b"", "text/plain")},
    )
    assert response.status_code == 400
    assert "empty (0 bytes)" in response.json()["detail"]


def test_scan_rejects_oversized_file(client):
    """Verify API rejects uploads above the configured limit before scanning."""
    response = client.post(
        "/api/scan",
        files={"file": ("large.yaml", b"a" * (5 * 1024 * 1024 + 1), "text/plain")},
    )
    assert response.status_code == 400
    assert "exceeds maximum allowed size" in response.json()["detail"]


def test_scan_rejects_invalid_yaml(client, kubernetes_invalid_syntax_path):
    """Verify invalid YAML syntax returns 400."""
    content = kubernetes_invalid_syntax_path.read_bytes()
    response = client.post(
        "/api/scan",
        files={"file": ("invalid.yaml", content, "application/x-yaml")},
    )
    assert response.status_code == 400
    assert "Invalid YAML syntax" in response.json()["detail"]


def test_scan_rejects_invalid_hcl(client, terraform_invalid_syntax_path):
    """Verify invalid HCL syntax returns 400."""
    content = terraform_invalid_syntax_path.read_bytes()
    response = client.post(
        "/api/scan",
        files={"file": ("invalid.tf", content, "text/plain")},
    )
    assert response.status_code == 400
    assert any(term in response.json()["detail"] for term in ("Invalid", "HCL", "Unclosed", "Mismatched"))


def test_scan_success_and_history_lookup(client):
    """Verify mocked successful scan stores result and allows retrieval via GET /api/scan/{id}."""
    mock_scan_response = ScanResponse(
        scan_id="scan_test_12345",
        filename="main.tf",
        framework="terraform",
        status="completed",
        summary=ScanSummary(total_findings=1, high=1),
        findings=[
            Finding(
                rule_id="CKV_AWS_20",
                severity="HIGH",
                file="main.tf",
                line=1,
                resource="aws_s3_bucket.test",
                title="S3 Bucket public read",
                check_result="FAILED",
            )
        ],
        errors=[],
    )

    with patch(
        "app.api.routes.scanner_engine.scan_file_content",
        new=AsyncMock(return_value=mock_scan_response),
    ):
        valid_tf = b'resource "aws_s3_bucket" "test" { bucket = "b" }'
        scan_res = client.post(
            "/api/scan",
            files={"file": ("main.tf", valid_tf, "text/plain")},
        )
        assert scan_res.status_code == 200
        data = scan_res.json()
        assert data["scan_id"] == "scan_test_12345"
        assert data["summary"]["total_findings"] == 1

        # Retrieve the scan from history
        history_res = client.get("/api/scan/scan_test_12345")
        assert history_res.status_code == 200
        hist_data = history_res.json()
        assert hist_data["scan_id"] == "scan_test_12345"
        assert hist_data["findings"][0]["rule_id"] == "CKV_AWS_20"


def test_get_scan_not_found(client):
    """Verify 404 returned for non-existent scan ID."""
    response = client.get("/api/scan/non_existent_id")
    assert response.status_code == 404
    assert "not found" in response.json()["detail"]


def test_scan_timeout_handling(client):
    """Verify scanner timeout returns 504 Gateway Timeout."""
    with patch(
        "app.api.routes.scanner_engine.scan_file_content",
        side_effect=ScanTimeoutError(timeout_seconds=60),
    ):
        valid_tf = b'resource "aws_s3_bucket" "test" { bucket = "b" }'
        response = client.post(
            "/api/scan",
            files={"file": ("main.tf", valid_tf, "text/plain")},
        )
        assert response.status_code == 504
        assert "timed out" in response.json()["detail"]


def test_scan_execution_failure_handling(client):
    """Verify scanner execution failure returns 500."""
    with patch(
        "app.api.routes.scanner_engine.scan_file_content",
        side_effect=ScannerExecutionError(message="Checkov subprocess crashed"),
    ):
        valid_tf = b'resource "aws_s3_bucket" "test" { bucket = "b" }'
        response = client.post(
            "/api/scan",
            files={"file": ("main.tf", valid_tf, "text/plain")},
        )
        assert response.status_code == 500
        assert response.json()["detail"] == "Scanner execution failed. Please retry or contact the service operator."

