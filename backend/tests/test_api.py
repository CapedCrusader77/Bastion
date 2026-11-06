"""API tests: upload, validation, history, detail, delete, stats and reports."""

from __future__ import annotations

import json

import pytest
from sqlalchemy import select

from app.models.scan import Finding, Scan
from tests.conftest import upload_file


def _create_scan(client, *paths, label: str | None = None):
    for path in paths:
        pass
    files = [upload_file(path) for path in paths]
    data = {"label": label} if label else None
    return client.post("/api/scans", files=files, data=data)


# ------------------------------------------------------------------ create / upload
def test_health_endpoint(client):
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["scanner_mode"] == "mock"
    assert body["database"] == "ok"


def test_upload_single_terraform_file(client, insecure_tf):
    response = _create_scan(client, insecure_tf)
    assert response.status_code == 201, response.text

    scan = response.json()
    assert scan["status"] == "completed"
    assert scan["total_findings"] >= 8
    assert scan["severity"]["critical"] >= 3
    assert scan["files"] == ["insecure_terraform.tf"]
    assert scan["scanner_mode"] == "mock"
    assert scan["llm_mode"] == "fallback"

    for finding in scan["findings"]:
        assert finding["explanation"]
        assert finding["attack_scenario"]
        assert finding["fixed_code"]
        assert finding["fix_explanation"]
        assert finding["original_code"] == finding["code_snippet"]
        assert finding["file_type"] == "terraform"
        assert finding["severity"] in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


def test_upload_kubernetes_file(client, insecure_k8s):
    response = _create_scan(client, insecure_k8s)
    assert response.status_code == 201
    scan = response.json()
    assert scan["files"] == ["insecure_kubernetes.yaml"]
    rule_ids = {finding["rule_id"] for finding in scan["findings"]}
    assert {"CKV_K8S_16", "CKV_K8S_28", "CKV_K8S_12"} <= rule_ids


def test_upload_multiple_files_and_label(client, insecure_tf, insecure_k8s):
    response = _create_scan(client, insecure_tf, insecure_k8s, label="Bundle scan")
    assert response.status_code == 201
    scan = response.json()
    assert scan["label"] == "Bundle scan"
    assert scan["file_count"] == 2
    assert set(scan["files"]) == {"insecure_terraform.tf", "insecure_kubernetes.yaml"}
    assert scan["total_findings"] == sum(
        [
            scan["severity"]["critical"],
            scan["severity"]["high"],
            scan["severity"]["medium"],
            scan["severity"]["low"],
            scan["severity"]["info"],
        ]
    )


def test_upload_secure_files_returns_zero_findings(client, secure_tf, secure_k8s):
    response = _create_scan(client, secure_tf, secure_k8s)
    assert response.status_code == 201
    scan = response.json()
    assert scan["total_findings"] == 0
    assert scan["findings"] == []


def test_upload_rejects_wrong_extension(client):
    response = client.post(
        "/api/scans", files=[("files", ("notes.txt", b"hello", "text/plain"))]
    )
    assert response.status_code == 400
    body = response.json()
    assert body["error"]["code"] == "VALIDATION_ERROR"
    assert ".txt" in body["error"]["message"]


def test_upload_rejects_empty_file(client):
    response = client.post("/api/scans", files=[("files", ("empty.tf", b"", "text/plain"))])
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"


def test_upload_rejects_oversized_file(client):
    payload = b"#" * (2 * 1024 * 1024 + 10)
    response = client.post("/api/scans", files=[("files", ("big.tf", payload, "text/plain"))])
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "UPLOAD_TOO_LARGE"


def test_upload_rejects_binary_file(client):
    response = client.post("/api/scans", files=[("files", ("bin.tf", b"a\x00b", "text/plain"))])
    assert response.status_code == 400


def test_upload_requires_at_least_one_file(client):
    response = client.post("/api/scans")
    assert response.status_code == 422


def test_upload_sanitises_path_traversal_name(client, insecure_tf):
    content = insecure_tf.read_bytes()
    response = client.post(
        "/api/scans",
        files=[("files", ("../../../etc/passwd.tf", content, "text/plain"))],
    )
    assert response.status_code == 201
    # Only the final path component is stored, never the traversal sequence.
    assert response.json()["files"] == ["passwd.tf"]


def test_upload_rejects_too_many_files(client, insecure_tf):
    content = insecure_tf.read_bytes()
    files = [("files", (f"file{i}.tf", content, "text/plain")) for i in range(11)]
    response = client.post("/api/scans", files=files)
    assert response.status_code == 413


# ------------------------------------------------------------------------ history
def test_history_is_paginated_and_newest_first(client, insecure_tf, secure_tf):
    first = _create_scan(client, insecure_tf).json()
    second = _create_scan(client, secure_tf).json()

    response = client.get("/api/scans?page=1&page_size=1")
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 2
    assert body["pages"] == 2
    assert body["items"][0]["id"] == second["id"]
    assert body["items"][0]["id"] != first["id"]

    page_two = client.get("/api/scans?page=2&page_size=1").json()
    assert page_two["items"][0]["id"] == first["id"]


def test_history_rejects_invalid_page_size(client):
    assert client.get("/api/scans?page_size=1000").status_code == 422


# ------------------------------------------------------------------------- detail
def test_get_scan_detail(client, insecure_tf):
    scan_id = _create_scan(client, insecure_tf).json()["id"]
    response = client.get(f"/api/scans/{scan_id}")
    assert response.status_code == 200
    body = response.json()
    assert body["id"] == scan_id
    assert len(body["findings"]) == body["total_findings"]


def test_get_missing_scan_returns_structured_404(client):
    response = client.get("/api/scans/424242")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "SCAN_NOT_FOUND"


def test_findings_endpoint(client, insecure_k8s):
    scan_id = _create_scan(client, insecure_k8s).json()["id"]
    response = client.get(f"/api/scans/{scan_id}/findings")
    assert response.status_code == 200
    assert response.json()["scan_id"] == scan_id


# ------------------------------------------------------------------------- delete
def test_delete_scan_removes_findings(client, db_session, insecure_tf):
    scan_id = _create_scan(client, insecure_tf).json()["id"]
    assert client.delete(f"/api/scans/{scan_id}").status_code == 204
    assert client.get(f"/api/scans/{scan_id}").status_code == 404

    # Cascade: no orphan findings are left behind.
    remaining = db_session.execute(
        select(Finding).where(Finding.scan_id == scan_id)
    ).scalars().all()
    assert remaining == []


def test_delete_missing_scan_returns_404(client):
    assert client.delete("/api/scans/999999").status_code == 404


# -------------------------------------------------------------------------- stats
def test_stats_aggregate_real_data(client, insecure_tf, insecure_k8s):
    first = _create_scan(client, insecure_tf).json()
    second = _create_scan(client, insecure_k8s).json()

    response = client.get("/api/stats")
    assert response.status_code == 200
    stats = response.json()

    assert stats["totals"]["scans"] == 2
    assert stats["totals"]["findings"] == first["total_findings"] + second["total_findings"]
    assert sum(stats["severity"].values()) == stats["totals"]["findings"]

    # Trend is chronological (oldest first) and covers both scans.
    assert [point["scan_id"] for point in stats["trend"]] == [first["id"], second["id"]]
    assert stats["trend"][0]["critical"] == first["severity"]["critical"]

    assert stats["top_rules"]
    top = stats["top_rules"][0]
    assert top["count"] >= 1
    assert top["severity"] in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


def test_stats_empty_database(client):
    stats = client.get("/api/stats").json()
    assert stats["totals"]["scans"] == 0
    assert stats["totals"]["findings"] == 0
    assert stats["trend"] == []
    assert stats["top_rules"] == []


# ------------------------------------------------------------------------ reports
@pytest.mark.parametrize(
    ("fmt", "extension", "expected_type"),
    [
        ("pdf", "pdf", "application/pdf"),
        ("md", "md", "text/markdown"),
        ("json", "json", "application/json"),
    ],
)
def test_report_downloads(client, insecure_tf, insecure_k8s, fmt, extension, expected_type):
    scan_id = _create_scan(client, insecure_tf, insecure_k8s).json()["id"]
    response = client.get(f"/api/scans/{scan_id}/report?format={fmt}")

    assert response.status_code == 200
    assert expected_type in response.headers["content-type"]
    assert (
        response.headers["content-disposition"]
        == f'attachment; filename="scan-{scan_id}-report.{extension}"'
    )
    assert response.content


def test_pdf_report_is_a_real_pdf(client, insecure_tf):
    scan_id = _create_scan(client, insecure_tf).json()["id"]
    payload = client.get(f"/api/scans/{scan_id}/report?format=pdf").content
    assert payload.startswith(b"%PDF-")
    assert payload.rstrip().endswith(b"%%EOF")
    assert b"ReportLab" in payload or b"reportlab" in payload


def test_markdown_report_contains_explanations_and_fixes(client, insecure_tf):
    scan_id = _create_scan(client, insecure_tf).json()["id"]
    text = client.get(f"/api/scans/{scan_id}/report?format=md").text
    assert "# IaC Security Reviewer" in text
    assert "Risk summary" in text
    assert "Before (vulnerable)" in text
    assert "After (fixed)" in text
    assert "CKV_AWS_20" in text
    assert "acl = \"public-read\"" in text


def test_json_report_structure(client, insecure_tf):
    scan = _create_scan(client, insecure_tf).json()
    payload = json.loads(client.get(f"/api/scans/{scan['id']}/report?format=json").content)
    assert set(payload) == {"report", "scan", "summary", "findings"}
    assert payload["scan"]["id"] == scan["id"]
    assert payload["summary"]["total_findings"] == scan["total_findings"]
    finding = payload["findings"][0]
    assert set(finding) >= {"rule_id", "severity", "original_code", "fixed_code", "explanation"}


def test_unsupported_report_format(client, insecure_tf):
    scan_id = _create_scan(client, insecure_tf).json()["id"]
    response = client.get(f"/api/scans/{scan_id}/report?format=docx")
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "UNSUPPORTED_FORMAT"


def test_report_for_missing_scan(client):
    assert client.get("/api/scans/777/report?format=pdf").status_code == 404


# ------------------------------------------------------------------- persistence
def test_scan_and_findings_are_persisted(client, db_session, insecure_tf):
    scan_id = _create_scan(client, insecure_tf).json()["id"]
    scan = db_session.get(Scan, scan_id)
    assert scan is not None
    assert scan.status == "completed" or scan.status.value == "COMPLETED"
    assert scan.total_findings > 0
    assert scan.completed_at is not None

    findings = db_session.execute(
        select(Finding).where(Finding.scan_id == scan_id)
    ).scalars().all()
    assert len(findings) == scan.total_findings
    for finding in findings:
        assert finding.code_snippet  # original_code
        assert finding.fixed_code
        assert len(finding.snippet_hash) == 64


def test_identical_uploads_reuse_cached_explanation(client, db_session, insecure_tf):
    first = _create_scan(client, insecure_tf).json()
    second = _create_scan(client, insecure_tf).json()

    sources_first = {f["explanation_source"] for f in first["findings"]}
    assert sources_first == {"fallback"}

    # Same rule + same snippet is served from the persisted cache on the second scan.
    sources_second = {f["explanation_source"] for f in second["findings"]}
    assert "cache" in sources_second
