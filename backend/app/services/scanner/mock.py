"""Mock scanner (Person 2 stand-in -- NOT the detection engine).

This exists so the AI/dashboard half can be developed and demoed before Person 1
delivers the real Checkov/Trivy service. It computes line-accurate findings with
small regex heuristics; it is not a security product and makes no coverage claim.
The real scanner replaces this by setting ``SCANNER_MODE=http``.


Deterministic, dependency-free implementation of the scanner contract used while
the real Checkov/Trivy service is being built. It runs real (small) heuristics on
the uploaded content, so *any* Terraform or Kubernetes file produces plausible,
line-accurate findings - not just the bundled samples.
"""

from __future__ import annotations

from app.models.enums import FileType
from app.schemas.finding import ScannerFinding
from app.services.scanner.base import BaseScanner, UploadedFile
from app.services.scanner.k8s_checks import check_kubernetes
from app.services.scanner.tf_checks import check_terraform


class MockScanner(BaseScanner):
    """Heuristic scanner used by default (``SCANNER_MODE=mock``)."""

    mode = "mock"

    async def _scan(self, files: list[UploadedFile]) -> list[ScannerFinding]:
        findings: list[ScannerFinding] = []

        for uploaded in files:
            checker = check_terraform if uploaded.file_type is FileType.TERRAFORM else check_kubernetes
            for raw in checker(uploaded.content):
                findings.append(
                    ScannerFinding(
                        file_name=uploaded.name,
                        line_start=raw.line_start,
                        line_end=raw.line_end,
                        severity=raw.severity,
                        rule_id=raw.rule_id,
                        title=raw.title,
                        resource=raw.resource,
                        code_snippet=raw.snippet,
                        file_type=uploaded.file_type,
                    )
                )

        return findings
