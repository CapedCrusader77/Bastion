"""Checkov scanner execution engine using secure subprocess invocation."""

import asyncio
import json
import logging
import os
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, Optional, Union
from app.config import Settings, get_settings
from app.core.exceptions import ScannerExecutionError, ScanTimeoutError
from app.core.security import secure_temporary_directory
from app.models.request import ScanOptions
from app.models.response import ScanResponse
from app.scanner.normalizer import normalize_checkov_output

logger = logging.getLogger(__name__)


class CheckovScannerEngine:
    """Orchestrates secure Checkov subprocess execution against isolated files."""

    def __init__(self, settings: Optional[Settings] = None):
        self.settings = settings or get_settings()

    async def scan_file_content(
        self,
        content: str,
        filename: str,
        framework: str,
        options: Optional[ScanOptions] = None,
    ) -> ScanResponse:
        """Write content to an isolated temporary directory, invoke Checkov, and return normalized findings.

        Ensures:
        - Files are written inside a transient directory that is wiped immediately after scan.
        - Subprocess executes strictly without shell interpolation (shell=False).
        - Timeouts are strictly enforced.
        - Environment variables enforce offline scanning and prevent external network calls.
        """
        scan_id = f"scan_{uuid.uuid4().hex[:12]}"
        options = options or ScanOptions()

        with secure_temporary_directory(
            prefix="iac_run_",
            base_dir=self.settings.temp_dir_base,
        ) as temp_dir:
            target_file_path = temp_dir / filename
            target_file_path.write_text(content, encoding="utf-8")

            # Run Checkov against the target file
            raw_output = await self._execute_checkov(
                file_path=target_file_path,
                framework=framework,
                timeout_seconds=self.settings.scanner_timeout_seconds,
            )

            # Normalize raw output to standard contract
            return normalize_checkov_output(
                raw_output=raw_output,
                scan_id=scan_id,
                filename=filename,
                framework=framework,
                severity_threshold=options.severity_threshold,
                include_passed=options.include_passed,
            )

    async def _execute_checkov(
        self,
        file_path: Path,
        framework: str,
        timeout_seconds: int,
    ) -> Union[Dict[str, Any], list]:
        """Execute checkov as a subprocess with safe arguments and timeout controls."""
        cmd = [
            sys.executable,
            "-m",
            "checkov.main",
            "-f",
            file_path.name,
            "--framework",
            framework,
            "-o",
            "json",
            "--quiet",
            "--compact",
            "-s",  # Soft fail so process returns 0 when violations exist
            "--skip-download",
        ]

        # Prevent Checkov from querying external Prisma / Bridgecrew endpoints
        env = os.environ.copy()
        env["BC_SKIP_MAPPING"] = "true"
        env["CHECKOV_ENABLE_MARKDOWN"] = "FALSE"

        try:
            # Run in worker thread for Windows stability and clean pipe handling
            result = await asyncio.to_thread(
                self._run_subprocess_sync,
                cmd=cmd,
                env=env,
                timeout_seconds=timeout_seconds,
                cwd=str(file_path.parent),
            )

            stdout_str = result.stdout.strip()
            stderr_str = result.stderr.strip()

            # Empty stdout check
            if not stdout_str:
                if result.returncode != 0:
                    raise ScannerExecutionError(
                        message=f"Scanner exited with code {result.returncode} and produced no output.",
                        stderr=stderr_str,
                    )
                # No findings and clean exit
                return {"check_type": framework, "results": {"failed_checks": []}, "summary": {}}

            # Find the JSON substring if checkov outputs banners
            json_text = self._extract_json_payload(stdout_str)

            try:
                parsed = json.loads(json_text)
                return parsed
            except json.JSONDecodeError as exc:
                raise ScannerExecutionError(
                    message=f"Scanner output could not be parsed as JSON: {exc}",
                    stderr=stderr_str or stdout_str[:500],
                )

        except subprocess.TimeoutExpired:
            raise ScanTimeoutError(timeout_seconds)
        except (ScanTimeoutError, ScannerExecutionError):
            raise
        except Exception as exc:
            raise ScannerExecutionError(
                message=f"Unexpected scanner process error: {str(exc)}"
            )

    @staticmethod
    def _run_subprocess_sync(
        cmd: list,
        env: dict,
        timeout_seconds: int,
        cwd: str | None = None,
    ) -> subprocess.CompletedProcess:
        """Run subprocess synchronously in a thread with timeout."""
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout_seconds,
            cwd=cwd,
            shell=False,
        )

    @staticmethod
    def _extract_json_payload(raw_text: str) -> str:
        """Extract JSON structure if stdout contains non-JSON prefix or suffix lines."""
        text = raw_text.strip()
        if (text.startswith("{") and text.endswith("}")) or (text.startswith("[") and text.endswith("]")):
            return text

        # Locate first '{' or '[' and matching last '}' or ']'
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
