"""Scanner interface.

The scanner contract is frozen: an implementation receives the uploaded files and
returns ``list[ScannerFinding]`` with exactly the fields declared in
``app.schemas.finding.ScannerFinding``. The Analysis half of the product never
assumes anything else about how findings are produced.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from contextvars import ContextVar
from dataclasses import dataclass

from app.core.errors import ScannerError
from app.models.enums import FileType
from app.schemas.finding import ScannerFinding

TERRAFORM_EXTENSIONS = {".tf"}
KUBERNETES_EXTENSIONS = {".yaml", ".yml"}

# True when the last scan in this request used a weaker stand-in engine.
# A context variable, because scanner instances are shared between requests.
fallback_used: ContextVar[bool] = ContextVar("scanner_fallback_used", default=False)


@dataclass(frozen=True, slots=True)
class UploadedFile:
    """An in-memory uploaded file (already validated by the router)."""

    name: str
    content: str
    size_bytes: int

    @property
    def file_type(self) -> FileType:
        suffix = "." + self.name.rsplit(".", 1)[-1].lower() if "." in self.name else ""
        if suffix in TERRAFORM_EXTENSIONS:
            return FileType.TERRAFORM
        if suffix in KUBERNETES_EXTENSIONS:
            return FileType.KUBERNETES
        raise ScannerError(
            f"Unsupported file type for {self.name!r}. Allowed: .tf, .yaml, .yml",
            status_code=400,
            code="UNSUPPORTED_FILE_TYPE",
        )


class BaseScanner(ABC):
    """Common scanner behaviour + the single method implementations must provide."""

    mode: str = "base"

    @abstractmethod
    async def _scan(self, files: list[UploadedFile]) -> list[ScannerFinding]:
        """Return raw findings for the given files."""

    async def scan(self, files: list[UploadedFile]) -> list[ScannerFinding]:
        """Public entry point: runs the implementation and sanitises its output."""
        if not files:
            raise ScannerError("No files supplied to the scanner.", status_code=400)
        fallback_used.set(False)
        findings = await self._scan(files)
        return self._normalise(findings, files)

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _normalise(findings: list[ScannerFinding], files: list[UploadedFile]) -> list[ScannerFinding]:
        """Clamp line numbers, drop duplicates and sort by severity then location."""
        allowed_names = {f.name for f in files}
        cleaned: list[ScannerFinding] = []
        seen: set[tuple[str, str, int, str]] = set()

        for finding in findings:
            if finding.file_name not in allowed_names:
                # A scanner must never invent file names: it is the only field that
                # ends up in reports, so we drop anything pointing outside the upload.
                continue
            key = (finding.file_name, finding.rule_id, finding.line_start, finding.title)
            if key in seen:
                continue
            seen.add(key)
            cleaned.append(
                finding.model_copy(
                    update={
                        "line_start": max(1, finding.line_start),
                        "line_end": max(max(1, finding.line_start), finding.line_end),
                        "code_snippet": _strip_ansi(finding.code_snippet),
                    }
                )
            )

        cleaned.sort(
            key=lambda f: (
                f.severity.rank,
                f.file_name,
                f.line_start,
                f.rule_id,
            )
        )
        return cleaned


_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")


def _strip_ansi(text: str) -> str:
    """Scanners often emit ANSI colour codes; strip them before storing/rendering."""
    return _ANSI_RE.sub("", text or "")
