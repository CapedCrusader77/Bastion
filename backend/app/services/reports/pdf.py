"""PDF report built with ReportLab (pure Python, installs cleanly on Windows).

Layout: cover block → risk summary (table + bar chart) → one section per finding
with plain-language explanation, attack scenario and a before/after code diff.
"""

from __future__ import annotations

from datetime import datetime

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
    XPreformatted,
)
from xml.sax.saxutils import escape

from app.core.config import settings
from app.models.enums import Severity
from app.models.scan import Scan
from app.services.reports.common import scan_to_dict

SEVERITY_COLORS = {
    Severity.CRITICAL.value: colors.HexColor("#e11d48"),
    Severity.HIGH.value: colors.HexColor("#ea580c"),
    Severity.MEDIUM.value: colors.HexColor("#ca8a04"),
    Severity.LOW.value: colors.HexColor("#0284c7"),
    Severity.INFO.value: colors.HexColor("#64748b"),
}

INK = colors.HexColor("#0f172a")
MUTED = colors.HexColor("#475569")


def _safe(text: str) -> str:
    """Make text safe for the built-in Type-1 fonts (Latin-1 only) and for XML."""
    cleaned = (text or "").encode("latin-1", "replace").decode("latin-1")
    return escape(cleaned)


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle(
            "ReportTitle",
            parent=base["Title"],
            fontName="Helvetica-Bold",
            fontSize=20,
            leading=24,
            textColor=INK,
            alignment=TA_LEFT,
            spaceAfter=2 * mm,
        ),
        "subtitle": ParagraphStyle(
            "Subtitle", parent=base["Normal"], fontSize=9.5, leading=13, textColor=MUTED
        ),
        "h2": ParagraphStyle(
            "H2",
            parent=base["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=13,
            leading=16,
            textColor=INK,
            spaceBefore=4 * mm,
            spaceAfter=2 * mm,
        ),
        "h3": ParagraphStyle(
            "H3",
            parent=base["Heading3"],
            fontName="Helvetica-Bold",
            fontSize=10.5,
            leading=13,
            textColor=INK,
            spaceBefore=3 * mm,
            spaceAfter=1.5 * mm,
        ),
        "label": ParagraphStyle(
            "Label",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=8.5,
            leading=11,
            textColor=MUTED,
            spaceBefore=1.5 * mm,
            spaceAfter=1 * mm,
        ),
        "body": ParagraphStyle(
            "Body", parent=base["Normal"], fontSize=9.5, leading=13.5, textColor=INK
        ),
        "meta": ParagraphStyle(
            "Meta", parent=base["Normal"], fontSize=8.5, leading=11.5, textColor=MUTED
        ),
        "code": ParagraphStyle(
            "Code",
            parent=base["Code"],
            fontName="Courier",
            fontSize=7.2,
            leading=9.2,
            textColor=INK,
        ),
    }


def _code_block(code: str, style: ParagraphStyle) -> XPreformatted:
    """Monospaced, wrapped code block."""
    body = escape((code or "# (no code provided)").encode("latin-1", "replace").decode("latin-1"))
    return XPreformatted(body, style)


def _code_table(code: str, style: ParagraphStyle, background: colors.Color, width: float) -> Table:
    table = Table([[_code_block(code, style)]], colWidths=[width])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), background),
                ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#cbd5e1")),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return table


def _summary_chart(counts: dict[str, int]) -> Drawing:
    """Small bar chart of findings per severity."""
    labels = [severity.value for severity in Severity]
    values = [counts.get(label, 0) for label in labels]

    drawing = Drawing(430, 120)
    chart = VerticalBarChart()
    chart.x = 30
    chart.y = 25
    chart.width = 370
    chart.height = 80
    chart.data = [values]
    chart.categoryAxis.categoryNames = labels
    chart.categoryAxis.labels.fontSize = 7
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = max(values + [1]) + 1
    chart.valueAxis.valueStep = max(1, (max(values + [1]) + 1) // 4)
    chart.valueAxis.labels.fontSize = 7
    chart.bars[0].strokeColor = None
    chart.barWidth = 8
    drawing.add(chart)

    # Colour each bar by severity.
    for index, label in enumerate(labels):
        chart.bars[(0, index)].fillColor = SEVERITY_COLORS[label]
    return drawing


def render_pdf(scan: Scan) -> bytes:
    """Return the PDF report as bytes."""
    import io

    data = scan_to_dict(scan)
    scan_info = data["scan"]
    summary = data["summary"]
    findings = data["findings"]
    style = _styles()

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title=f"Security report - scan #{scan_info['id']}",
        author=settings.REPORT_BRAND,
        subject="Infrastructure-as-Code security report",
    )
    content_width = doc.width

    story: list = []
    story.append(Paragraph(_safe(settings.REPORT_BRAND), style["title"]))
    story.append(
        Paragraph(
            _safe(f"Infrastructure-as-Code security report - scan #{scan_info['id']}"),
            style["subtitle"],
        )
    )
    story.append(Spacer(1, 3 * mm))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#e2e8f0")))

    meta_rows = [
        ["Scan label", scan_info["label"]],
        ["Created (UTC)", scan_info["created_at"]],
        ["Files scanned", str(scan_info["file_count"])],
        ["Files with findings", ", ".join(scan_info["files"]) or "none"],
        ["Scanner mode", scan_info["scanner_mode"]],
        ["AI analysis", scan_info["llm_mode"]],
        ["Duration", f"{scan_info['duration_ms']} ms"],
    ]
    meta_table = Table(
        [[Paragraph(_safe(k), style["meta"]), Paragraph(_safe(v), style["meta"])] for k, v in meta_rows],
        colWidths=[35 * mm, content_width - 35 * mm],
    )
    meta_table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 1.5),
                ("TOPPADDING", (0, 0), (-1, -1), 1.5),
            ]
        )
    )
    story.append(Spacer(1, 2 * mm))
    story.append(meta_table)

    # ---------------- risk summary ----------------
    story.append(Paragraph("Risk summary", style["h2"]))
    total = summary["total_findings"]
    highest = next(
        (sev for sev in Severity if summary["by_severity"].get(sev.value, 0) > 0), None
    )
    verdict = (
        "No vulnerabilities detected in this scan."
        if total == 0
        else f"{total} finding(s) detected. Highest severity present: {highest.value if highest else 'n/a'}."
    )
    story.append(Paragraph(_safe(verdict), style["body"]))
    story.append(Spacer(1, 2 * mm))

    table_data = [["Severity", "Findings"]]
    for severity in Severity:
        table_data.append([severity.value, str(summary["by_severity"].get(severity.value, 0))])
    table_data.append(["TOTAL", str(total)])

    summary_table = Table(table_data, colWidths=[45 * mm, 25 * mm], hAlign="LEFT")
    table_style = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, -1), (-1, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, -1), (-1, -1), colors.HexColor("#f1f5f9")),
        ("ALIGN", (1, 0), (1, -1), "RIGHT"),
    ]
    for row_index, severity in enumerate(Severity, start=1):
        table_style.append(
            ("TEXTCOLOR", (0, row_index), (0, row_index), SEVERITY_COLORS[severity.value])
        )
        table_style.append(("FONTNAME", (0, row_index), (0, row_index), "Helvetica-Bold"))
    summary_table.setStyle(TableStyle(table_style))

    chart_and_table = Table(
        [[summary_table, _summary_chart(summary["by_severity"])]],
        colWidths=[75 * mm, content_width - 75 * mm],
    )
    chart_and_table.setStyle(
        TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0)])
    )
    story.append(chart_and_table)

    # ---------------- findings ----------------
    if not findings:
        story.append(Paragraph("Findings", style["h2"]))
        story.append(
            Paragraph(
                _safe(
                    "Every file in this scan passed the configured rules. Keep the "
                    "hardening in place and re-run the scan after infrastructure changes."
                ),
                style["body"],
            )
        )
    else:
        story.append(PageBreak())
        story.append(Paragraph("Findings", style["h2"]))
        story.append(
            Paragraph(
                _safe(
                    "Each finding lists the vulnerable code, a plain-language explanation, a "
                    "realistic attack scenario and the corrected code."
                ),
                style["meta"],
            )
        )

        grouped: dict[str, list[dict]] = {}
        for finding in findings:
            grouped.setdefault(finding["file_name"], []).append(finding)

        number = 0
        for file_name, file_findings in grouped.items():
            story.append(
                Paragraph(
                    _safe(f"{file_name} ({file_findings[0]['file_type']})"), style["h3"]
                )
            )
            for finding in file_findings:
                number += 1
                language = "hcl" if finding["file_type"] == "terraform" else "yaml"
                header_color = SEVERITY_COLORS.get(finding["severity"], MUTED)
                header = Table(
                    [
                        [
                            Paragraph(
                                _safe(f"{number}. [{finding['severity']}] {finding['title']}"),
                                style["body"].clone(
                                    "FindingHeader",
                                    fontName="Helvetica-Bold",
                                    fontSize=10,
                                    leading=13,
                                ),
                            )
                        ]
                    ],
                    colWidths=[content_width],
                )
                header.setStyle(
                    TableStyle(
                        [
                            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
                            ("LINEBEFORE", (0, 0), (0, -1), 3, header_color),
                            ("LEFTPADDING", (0, 0), (-1, -1), 6),
                            ("TOPPADDING", (0, 0), (-1, -1), 4),
                            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                        ]
                    )
                )

                block: list = [
                    header,
                    Paragraph(
                        _safe(
                            f"Rule {finding['rule_id']} · Resource {finding['resource'] or 'n/a'} · "
                            f"Lines {finding['line_start']}-{finding['line_end']} · "
                            f"Explained by {finding['explanation_source']}"
                        ),
                        style["meta"],
                    ),
                    Paragraph("What this means", style["label"]),
                    Paragraph(_safe(finding["explanation"]), style["body"]),
                    Paragraph("How an attacker could use it", style["label"]),
                    Paragraph(_safe(finding["attack_scenario"]), style["body"]),
                    Paragraph(f"Before (vulnerable {language})", style["label"]),
                    _code_table(
                        finding["original_code"], style["code"], colors.HexColor("#fef2f2"), content_width
                    ),
                    Paragraph(f"After (fixed {language})", style["label"]),
                    _code_table(
                        finding["fixed_code"], style["code"], colors.HexColor("#f0fdf4"), content_width
                    ),
                    Paragraph("Why the fix works", style["label"]),
                    Paragraph(_safe(finding["fix_explanation"]), style["body"]),
                    Spacer(1, 4 * mm),
                ]
                # Keep the header with its first paragraphs, but allow long code to split.
                story.append(KeepTogether(block[:5]))
                story.extend(block[5:])

    story.append(Spacer(1, 4 * mm))
    story.append(HRFlowable(width="100%", thickness=0.7, color=colors.HexColor("#e2e8f0")))
    story.append(
        Paragraph(
            _safe(
                f"Generated by {settings.REPORT_BRAND} v{settings.APP_VERSION} at "
                f"{datetime.now().isoformat(timespec='seconds')}. Findings come from the configured "
                "scanner; always review suggested fixes before applying them."
            ),
            style["meta"],
        )
    )

    doc.build(story)
    return buffer.getvalue()
