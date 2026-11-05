"""Integration tests executing real Checkov scanner subprocesses against sample files."""

import pytest
from app.scanner.engine import CheckovScannerEngine


@pytest.mark.asyncio
async def test_integration_scan_terraform_vulnerable(terraform_vulnerable_path):
    """Integration test: Checkov scans a vulnerable Terraform file and detects real misconfigurations."""
    engine = CheckovScannerEngine()
    content = terraform_vulnerable_path.read_text(encoding="utf-8")

    response = await engine.scan_file_content(
        content=content,
        filename="vulnerable.tf",
        framework="terraform",
    )

    assert response.status == "completed"
    assert response.filename == "vulnerable.tf"
    assert response.framework == "terraform"
    assert response.summary.total_findings > 0

    # Verify that the known misconfiguration for public read ACL is detected
    rule_ids = [f.rule_id for f in response.findings]
    assert "CKV_AWS_20" in rule_ids, "Expected CKV_AWS_20 (S3 public READ ACL) finding"

    # Verify findings data model structure
    sample_finding = next(f for f in response.findings if f.rule_id == "CKV_AWS_20")
    assert sample_finding.check_result == "FAILED"
    assert sample_finding.scanner == "checkov"
    assert sample_finding.resource == "aws_s3_bucket.insecure_bucket"
    assert sample_finding.original_finding is not None
    assert sample_finding.original_finding["check_id"] == "CKV_AWS_20"


@pytest.mark.asyncio
async def test_integration_scan_terraform_valid(terraform_valid_path):
    """Integration test: Checkov scans a hardened Terraform file."""
    engine = CheckovScannerEngine()
    content = terraform_valid_path.read_text(encoding="utf-8")

    response = await engine.scan_file_content(
        content=content,
        filename="valid.tf",
        framework="terraform",
    )

    assert response.status == "completed"
    assert response.filename == "valid.tf"
    assert response.framework == "terraform"

    # Verify no public ACL or missing encryption errors on the secure bucket
    rule_ids = [f.rule_id for f in response.findings]
    assert "CKV_AWS_20" not in rule_ids, "Secure bucket must not fail CKV_AWS_20"


@pytest.mark.asyncio
async def test_integration_scan_kubernetes_vulnerable(kubernetes_vulnerable_path):
    """Integration test: Checkov scans a vulnerable Kubernetes manifest and detects real misconfigurations."""
    engine = CheckovScannerEngine()
    content = kubernetes_vulnerable_path.read_text(encoding="utf-8")

    response = await engine.scan_file_content(
        content=content,
        filename="vulnerable.yaml",
        framework="kubernetes",
    )

    assert response.status == "completed"
    assert response.filename == "vulnerable.yaml"
    assert response.framework == "kubernetes"
    assert response.summary.total_findings > 0

    rule_ids = [f.rule_id for f in response.findings]
    # Check for detected host network and allowPrivilegeEscalation issues
    assert "CKV_K8S_19" in rule_ids or "CKV_K8S_20" in rule_ids, (
        "Expected Kubernetes security findings for host network / privilege escalation"
    )


@pytest.mark.asyncio
async def test_integration_scan_kubernetes_valid(kubernetes_valid_path):
    """Integration test: Checkov scans a hardened Kubernetes manifest."""
    engine = CheckovScannerEngine()
    content = kubernetes_valid_path.read_text(encoding="utf-8")

    response = await engine.scan_file_content(
        content=content,
        filename="valid.yaml",
        framework="kubernetes",
    )

    assert response.status == "completed"
    assert response.filename == "valid.yaml"
    assert response.framework == "kubernetes"

    rule_ids = [f.rule_id for f in response.findings]
    # Hardened manifest should NOT fail privileged container or host PID checks
    assert "CKV_K8S_16" not in rule_ids
    assert "CKV_K8S_17" not in rule_ids
    assert "CKV_K8S_19" not in rule_ids


def test_integration_api_scan_endpoint_real_checkov(client, terraform_vulnerable_path):
    """End-to-end integration test through the FastAPI POST /api/scan endpoint using real Checkov."""
    content = terraform_vulnerable_path.read_bytes()
    response = client.post(
        "/api/scan",
        files={"file": ("vulnerable.tf", content, "text/plain")},
    )

    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "completed"
    assert data["filename"] == "vulnerable.tf"
    assert data["framework"] == "terraform"
    assert data["summary"]["total_findings"] > 0

    rule_ids = [f["rule_id"] for f in data["findings"]]
    assert "CKV_AWS_20" in rule_ids

    # Verify retrieval from scan history endpoint
    scan_id = data["scan_id"]
    hist_response = client.get(f"/api/scan/{scan_id}")
    assert hist_response.status_code == 200
    hist_data = hist_response.json()
    assert hist_data["scan_id"] == scan_id
    assert hist_data["summary"]["total_findings"] == data["summary"]["total_findings"]

