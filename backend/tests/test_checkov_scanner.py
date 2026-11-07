"""Tests for the Checkov scanner integration (Person 1 + Person 2 seam)."""

from __future__ import annotations

import pytest
from app.models.enums import FileType, Severity
from app.services.scanner import UploadedFile
from app.services.scanner.checkov import CheckovScanner


def _upload(path, name: str | None = None) -> UploadedFile:
    return UploadedFile(
        name=name or path.name,
        content=path.read_text(encoding="utf-8"),
        size_bytes=len(path.read_bytes()),
    )


@pytest.mark.asyncio
async def test_checkov_scanner_mode():
    scanner = CheckovScanner()
    assert scanner.mode == "checkov"


@pytest.mark.asyncio
async def test_checkov_scan_insecure_terraform(insecure_tf):
    scanner = CheckovScanner()
    findings = await scanner.scan([_upload(insecure_tf)])

    assert len(findings) > 0
    rule_ids = {f.rule_id for f in findings}

    # Core high-severity Terraform misconfigurations must be detected
    assert "CKV_AWS_20" in rule_ids, "Expected CKV_AWS_20 (S3 public read ACL)"
    assert "CKV_AWS_24" in rule_ids, "Expected CKV_AWS_24 (SSH open to internet)"

    for finding in findings:
        assert finding.file_name == insecure_tf.name
        assert finding.file_type is FileType.TERRAFORM
        assert finding.severity in set(Severity)
        assert finding.line_start >= 1
        assert finding.line_end >= finding.line_start
        assert finding.rule_id
        assert finding.title
        # Code snippet should be extracted from the file
        assert isinstance(finding.code_snippet, str)


@pytest.mark.asyncio
async def test_checkov_scan_insecure_kubernetes(insecure_k8s):
    scanner = CheckovScanner()
    findings = await scanner.scan([_upload(insecure_k8s)])

    assert len(findings) > 0
    rule_ids = {f.rule_id for f in findings}

    # Core Kubernetes misconfigurations must be detected
    assert any(
        r in rule_ids for r in ["CKV_K8S_16", "CKV_K8S_19", "CKV_K8S_20", "CKV_K8S_11", "CKV_K8S_10"]
    ), "Expected standard Kubernetes security findings"

    for finding in findings:
        assert finding.file_name == insecure_k8s.name
        assert finding.file_type is FileType.KUBERNETES
        assert finding.severity in set(Severity)
        assert finding.line_start >= 1
        assert finding.line_end >= finding.line_start
        assert finding.rule_id
        assert finding.title

