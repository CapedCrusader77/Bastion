"""Report generation (PDF / Markdown / JSON)."""

from __future__ import annotations

from dataclasses import dataclass

from app.core.errors import AppError
from app.models.scan import Scan
from app.services.reports.json_report import render_json
from app.services.reports.markdown import render_markdown
from app.services.reports.pdf import render_pdf

__all__ = ["ReportFormat", "render_report", "REPORT_FORMATS"]


@dataclass(frozen=True)
class ReportFormat:
    key: str
    extension: str
    media_type: str
    renderer: object


REPORT_FORMATS: dict[str, ReportFormat] = {
    "pdf": ReportFormat("pdf", "pdf", "application/pdf", render_pdf),
    "md": ReportFormat("md", "md", "text/markdown; charset=utf-8", render_markdown),
    "markdown": ReportFormat("md", "md", "text/markdown; charset=utf-8", render_markdown),
    "json": ReportFormat("json", "json", "application/json; charset=utf-8", render_json),
}


def render_report(scan: Scan, fmt: str) -> tuple[bytes, str, str]:
    """Return ``(payload, extension, media_type)`` for the requested format."""
    normalised = (fmt or "").strip().lower().lstrip(".")
    report_format = REPORT_FORMATS.get(normalised)
    if report_format is None:
        raise AppError(
            f"Unsupported report format {fmt!r}. Use one of: pdf, md, json.",
            status_code=400,
            code="UNSUPPORTED_FORMAT",
        )
    payload = report_format.renderer(scan)  # type: ignore[operator]
    return payload, report_format.extension, report_format.media_type
