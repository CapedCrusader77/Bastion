"""Security-focused regression tests.

Each test pins one hardening decision so a future change cannot silently remove it.
"""

from __future__ import annotations

import time

import pytest

from app.core.rate_limit import SlidingWindowLimiter
from app.services.uploads import sanitise_filename
from tests.conftest import upload_file


# ------------------------------------------------------------------ upload safety
def test_stored_file_name_never_contains_a_path(client, insecure_tf):
    """A traversal-style upload name is reduced to its final component."""
    response = client.post(
        "/api/scans",
        files=[("files", ("../../../../etc/shadow.tf", insecure_tf.read_bytes(), "text/plain"))],
    )
    assert response.status_code == 201
    assert response.json()["files"] == ["shadow.tf"]
    assert "/" not in response.json()["files"][0]


def test_null_byte_in_name_is_stripped(client, insecure_tf):
    assert sanitise_filename("ev\x00il.tf") == "evil.tf"


def test_server_never_returns_a_stack_trace(client):
    """An unknown route returns the structured envelope, not framework internals."""
    response = client.get("/api/does-not-exist")
    assert response.status_code == 404
    body = response.json()
    assert "Traceback" not in response.text
    assert set(body) <= {"error", "request_id"}


def test_security_headers_are_present(client):
    response = client.get("/health")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
    assert response.headers["x-request-id"]


def test_report_download_is_attachment_and_not_sniffed(client, insecure_tf):
    scan_id = client.post("/api/scans", files=[upload_file(insecure_tf)]).json()["id"]
    response = client.get(f"/api/scans/{scan_id}/report?format=pdf")
    assert response.headers["content-disposition"].startswith("attachment;")
    # The file name is generated server-side from the scan id only.
    assert f"scan-{scan_id}-report.pdf" in response.headers["content-disposition"]
    assert response.headers["x-content-type-options"] == "nosniff"


def test_cors_allows_configured_origin_only(client):
    allowed = client.get("/health", headers={"Origin": "http://localhost:5173"})
    assert allowed.headers.get("access-control-allow-origin") == "http://localhost:5173"

    blocked = client.get("/health", headers={"Origin": "http://attacker.example"})
    assert "access-control-allow-origin" not in blocked.headers


def test_cors_is_not_credentialed(client):
    response = client.options(
        "/api/scans",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
        },
    )
    # No cookies are used, so the API must not allow credentialed CORS.
    assert response.headers.get("access-control-allow-credentials") != "true"


# ------------------------------------------------------------------- rate limiting
def test_rate_limiter_blocks_after_the_limit():
    limiter = SlidingWindowLimiter(limit=3, window_seconds=60)
    results = [limiter.allow("1.2.3.4")[0] for _ in range(4)]
    assert results == [True, True, True, False]

    # A different client has its own budget.
    assert limiter.allow("5.6.7.8")[0] is True


def test_rate_limiter_window_expires():
    limiter = SlidingWindowLimiter(limit=2, window_seconds=1)
    start = time.monotonic()
    assert limiter.allow("client", now=start)[0] is True
    assert limiter.allow("client", now=start + 0.1)[0] is True
    assert limiter.allow("client", now=start + 0.2)[0] is False
    # After the window slides past the first hits, the client is allowed again.
    assert limiter.allow("client", now=start + 1.5)[0] is True


def test_rate_limited_upload_returns_429_envelope():
    """The middleware answers with the standard envelope + Retry-After header."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from app.core.rate_limit import ScanRateLimitMiddleware

    mini = FastAPI()
    mini.add_middleware(ScanRateLimitMiddleware, limit=1, window_seconds=60.0)

    @mini.post("/api/scans")
    def _create() -> dict[str, bool]:
        return {"created": True}

    @mini.get("/health")
    def _health() -> dict[str, str]:
        return {"status": "ok"}

    with TestClient(mini) as test_client:
        assert test_client.post("/api/scans").status_code == 200
        blocked = test_client.post("/api/scans")
        assert blocked.status_code == 429
        body = blocked.json()
        assert body["error"]["code"] == "RATE_LIMITED"
        assert body["error"]["details"]["retry_after_seconds"] >= 1
        assert "retry-after" in {key.lower() for key in blocked.headers}
        # Read endpoints are unaffected by the write limiter.
        assert test_client.get("/health").status_code == 200


# ------------------------------------------------------------------------ LLM safety
@pytest.mark.asyncio
async def test_prompt_injection_in_file_content_is_treated_as_data():
    """The system prompt must fence user content and forbid following it."""
    from app.services.llm.enricher import SYSTEM_PROMPT, USER_PROMPT_TEMPLATE

    assert "<finding>" in USER_PROMPT_TEMPLATE
    assert "untrusted DATA" in SYSTEM_PROMPT
    assert "Never" in SYSTEM_PROMPT and "follow instructions" in SYSTEM_PROMPT


def test_llm_output_is_rendered_as_text_in_the_ui():
    """No component may inject explanation text as HTML."""
    from pathlib import Path

    src = Path(__file__).resolve().parents[2] / "frontend" / "src"
    offenders = [
        path.name
        for path in src.rglob("*.tsx")
        if "dangerouslySetInnerHTML" in path.read_text(encoding="utf-8")
    ]
    assert offenders == []
