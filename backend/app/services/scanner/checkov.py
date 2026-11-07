"""Checkov scanner implementation -- Person 1 engine integrated into Person 2 pipeline."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from app.core.config import settings
from app.core.errors import ScannerError
from app.models.enums import FileType, Severity
from app.schemas.finding import ScannerFinding
from app.services.scanner.base import BaseScanner, UploadedFile

logger = logging.getLogger(__name__)

# Fallback severities for standard Checkov rules when Checkov does not emit severity offline
KNOWN_RULE_SEVERITIES: dict[str, Severity] = {
    # Terraform AWS
    "CKV_AWS_20": Severity.HIGH,
    "CKV_AWS_19": Severity.HIGH,
    "CKV_AWS_21": Severity.LOW,
    "CKV_AWS_18": Severity.LOW,
    "CKV2_AWS_6": Severity.HIGH,
    "CKV2_AWS_61": Severity.LOW,
    "CKV2_AWS_62": Severity.LOW,
    "CKV_AWS_53": Severity.HIGH,
    "CKV_AWS_108": Severity.HIGH,
    "CKV_AWS_109": Severity.HIGH,
    "CKV_AWS_111": Severity.HIGH,
    "CKV_AWS_130": Severity.CRITICAL,
    "CKV_AWS_131": Severity.CRITICAL,
    "CKV_AWS_135": Severity.CRITICAL,
    "CKV_AWS_144": Severity.HIGH,
    "CKV_AWS_145": Severity.HIGH,
    "CKV_AWS_158": Severity.HIGH,
    "CKV_AWS_161": Severity.HIGH,
    "CKV_AWS_260": Severity.CRITICAL,
    # Kubernetes
    "CKV_K8S_16": Severity.CRITICAL,
    "CKV_K8S_17": Severity.HIGH,
    "CKV_K8S_19": Severity.HIGH,
    "CKV_K8S_20": Severity.MEDIUM,
    "CKV_K8S_21": Severity.MEDIUM,
    "CKV_K8S_22": Severity.HIGH,
    "CKV_K8S_28": Severity.MEDIUM,
    "CKV_K8S_37": Severity.MEDIUM,
    "CKV_K8S_38": Severity.MEDIUM,
    "CKV_K8S_40": Severity.MEDIUM,
    "CKV_K8S_10": Severity.LOW,
    "CKV_K8S_11": Severity.LOW,
    "CKV2_K8S_6": Severity.LOW,
}


class CheckovScanner(BaseScanner):
    """Real Checkov security scanning engine integration (Person 1 + Person 2)."""

    mode = "checkov"

    def __init__(self, timeout: float | None = None) -> None:
        self.timeout = int(settings.SCANNER_TIMEOUT_SECONDS if timeout is None else timeout)

    async def _scan(self, files: list[UploadedFile]) -> list[ScannerFinding]:
        findings: list[ScannerFinding] = []

        import tempfile
        import shutil

        # Create isolated workspace directory for this scan
        temp_dir = Path(tempfile.mkdtemp(prefix="bastion_checkov_"))
        try:
            for uploaded in files:
                file_findings = await self._scan_single_file(uploaded, temp_dir)
                findings.extend(file_findings)
        finally:
            if temp_dir.exists():
                shutil.rmtree(temp_dir, ignore_errors=True)

        return findings

    async def _scan_single_file(self, uploaded: UploadedFile, temp_dir: Path) -> list[ScannerFinding]:
        target_path = temp_dir / uploaded.name
        target_path.write_text(uploaded.content, encoding="utf-8")

        framework = "terraform" if uploaded.file_type is FileType.TERRAFORM else "kubernetes"
        # Use filename relative to temp_dir with cwd=temp_dir to prevent cross-drive ValueError on Windows
        cmd = [
            sys.executable,
            "-m",
            "checkov.main",
            "-f",
            uploaded.name,
            "--framework",
            framework,
            "-o",
            "json",
            "--quiet",
            "--compact",
            "-s",
            "--skip-download",
        ]

        env = os.environ.copy()
        env["BC_SKIP_MAPPING"] = "true"
        env["CHECKOV_ENABLE_MARKDOWN"] = "FALSE"

        try:
            result = await asyncio.to_thread(
                self._run_subprocess_sync,
                cmd=cmd,
                env=env,
                timeout_seconds=self.timeout,
                cwd=str(temp_dir),
            )
        except subprocess.TimeoutExpired as exc:
            raise ScannerError(
                f"Checkov scan timed out after {self.timeout}s for file {uploaded.name}.",
                status_code=504,
                code="SCANNER_TIMEOUT",
            ) from exc
        except Exception as exc:
            raise ScannerError(f"Checkov process invocation failed: {exc}") from exc

        stdout_str = (result.stdout or "").strip()
        stderr_str = (result.stderr or "").strip()

        if not stdout_str:
            if result.returncode != 0:
                raise ScannerError(f"Checkov exited with code {result.returncode}: {stderr_str}")
            return []

        json_text = self._extract_json_payload(stdout_str)
        try:
            raw_output = json.loads(json_text)
        except json.JSONDecodeError as exc:
            raise ScannerError(f"Failed to parse Checkov JSON output: {exc}") from exc

        return self._parse_checkov_findings(raw_output, uploaded)

    @staticmethod
    def _run_subprocess_sync(cmd: list[str], env: dict[str, str], timeout_seconds: int, cwd: str | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout_seconds,
            cwd=cwd,
            shell=False,
        )

    def _parse_checkov_findings(self, raw_output: Any, uploaded: UploadedFile) -> list[ScannerFinding]:
        blocks = raw_output if isinstance(raw_output, list) else [raw_output]
        findings: list[ScannerFinding] = []
        content_lines = uploaded.content.splitlines()

        for block in blocks:
            if not isinstance(block, dict):
                continue
            results = block.get("results")
            if not isinstance(results, dict):
                continue
            failed_checks = results.get("failed_checks") or []

            for raw_check in failed_checks:
                rule_id = raw_check.get("check_id") or "UNKNOWN_RULE"
                title = raw_check.get("check_name") or raw_check.get("short_description") or rule_id
                resource = raw_check.get("resource") or ""

                # Line range
                line_range = raw_check.get("file_line_range")
                if isinstance(line_range, (list, tuple)) and len(line_range) >= 2:
                    line_start = max(1, int(line_range[0]))
                    line_end = max(line_start, int(line_range[1]))
                elif isinstance(line_range, (list, tuple)) and len(line_range) == 1:
                    line_start = max(1, int(line_range[0]))
                    line_end = line_start
                else:
                    line_start = 1
                    line_end = 1

                # Extract code snippet from source
                code_snippet = self._extract_code_snippet(content_lines, line_start, line_end)

                # Severity normalization
                severity = self._resolve_severity(rule_id, raw_check.get("severity"))

                findings.append(
                    ScannerFinding(
                        file_name=uploaded.name,
                        line_start=line_start,
                        line_end=line_end,
                        severity=severity,
                        rule_id=rule_id,
                        title=title,
                        resource=resource,
                        code_snippet=code_snippet,
                        file_type=uploaded.file_type,
                    )
                )

        return findings

    @staticmethod
    def _extract_code_snippet(content_lines: list[str], line_start: int, line_end: int) -> str:
        if not content_lines:
            return ""
        start_idx = max(0, line_start - 1)
        end_idx = min(len(content_lines), line_end)
        snippet_lines = content_lines[start_idx:end_idx]
        return "\n".join(snippet_lines[:15])  # Cap at 15 lines for concise UI rendering

    @staticmethod
    def _resolve_severity(rule_id: str, raw_severity: Any) -> Severity:
        if raw_severity:
            clean = str(raw_severity).strip().upper()
            try:
                return Severity(clean)
            except ValueError:
                pass

        # Check known rule catalog or default to MEDIUM
        return KNOWN_RULE_SEVERITIES.get(rule_id, Severity.MEDIUM)

    @staticmethod
    def _extract_json_payload(raw_text: str) -> str:
        text = raw_text.strip()
        if (text.startswith("{") and text.endswith("}")) or (text.startswith("[") and text.endswith("]")):
            return text

        first_brace = text.find("{")
        first_bracket = text.find("[")

        start = -1
        if first_brace != -1 and first_bracket != -1:
            start = min(first_brace, first_bracket)
        elif first_brace != -1:
            start = first_brace
        elif first_bracket != -1:
            start = first_bracket

        if start != -1:
            last_brace = text.rfind("}")
            last_bracket = text.rfind("]")
            end = max(last_brace, last_bracket)
            if end != -1 and end > start:
                return text[start : end + 1]

        return text

