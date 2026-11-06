"""Scanner contract + mock implementation tests."""

from __future__ import annotations

import pytest

from app.models.enums import FileType, Severity
from app.services.scanner import UploadedFile, get_scanner
from app.services.scanner.mock import MockScanner


def _upload(path, name: str | None = None) -> UploadedFile:
    return UploadedFile(
        name=name or path.name, content=path.read_text(encoding="utf-8"), size_bytes=1
    )


@pytest.mark.asyncio
async def test_scanner_factory_defaults_to_mock():
    assert get_scanner().mode == "mock"


@pytest.mark.asyncio
async def test_insecure_terraform_findings(insecure_tf):
    findings = await MockScanner().scan([_upload(insecure_tf)])
    rule_ids = {finding.rule_id for finding in findings}

    # The three required demo risks must be present.
    assert {"CKV_AWS_20", "CKV_AWS_24", "CKV_AWS_16"} <= rule_ids
    assert len(findings) >= 8

    for finding in findings:
        assert finding.file_type is FileType.TERRAFORM
        assert finding.severity in set(Severity)
        assert finding.line_start >= 1
        assert finding.line_end >= finding.line_start
        assert finding.code_snippet.strip()
        assert finding.rule_id and finding.title


@pytest.mark.asyncio
async def test_insecure_kubernetes_findings(insecure_k8s):
    findings = await MockScanner().scan([_upload(insecure_k8s)])
    rule_ids = {finding.rule_id for finding in findings}

    # privileged container, runs as root, no limits, hostPath
    assert {"CKV_K8S_16", "CKV_K8S_23_USER", "CKV_K8S_12", "CKV_K8S_28"} <= rule_ids
    assert all(finding.file_type is FileType.KUBERNETES for finding in findings)


@pytest.mark.asyncio
async def test_secure_samples_are_clean(secure_tf, secure_k8s):
    findings = await MockScanner().scan([_upload(secure_tf), _upload(secure_k8s)])
    assert findings == [], [f"{f.file_name}:{f.rule_id}" for f in findings]


@pytest.mark.asyncio
async def test_findings_are_sorted_by_severity(insecure_tf):
    findings = await MockScanner().scan([_upload(insecure_tf)])
    ranks = [finding.severity.rank for finding in findings]
    assert ranks == sorted(ranks)


@pytest.mark.asyncio
async def test_mock_handles_garbage_without_crashing():
    upload = UploadedFile(name="weird.tf", content="{ { { not terraform", size_bytes=10)
    findings = await MockScanner().scan([upload])
    assert findings == []


@pytest.mark.asyncio
async def test_broken_yaml_returns_no_findings():
    upload = UploadedFile(name="broken.yaml", content="a:\n  - b\n c: [", size_bytes=10)
    findings = await MockScanner().scan([upload])
    assert findings == []
