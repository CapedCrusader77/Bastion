"""Per-request LLM key tests: UI key → header → provider, never persisted."""

from __future__ import annotations

import pytest

from app.core.config import settings
from app.services.llm.enricher import EnrichmentService
from app.services.llm.provider import GeminiProvider, build_provider
from tests.conftest import upload_file


# ------------------------------------------------------------------ provider
def test_build_provider_uses_gemini_when_env_provider_is_none():
    """A pasted UI key must work even when the server env has no provider."""
    provider = build_provider(api_key="test-ui-key")
    assert isinstance(provider, GeminiProvider)
    assert provider._model == settings.LLM_GEMINI_MODEL


def test_build_provider_without_key_returns_none():
    assert build_provider() is None
    assert build_provider(api_key="") is None


def test_build_provider_env_key_respects_env_provider(monkeypatch):
    """An env-configured provider still wins when no per-request key is given."""
    monkeypatch.setattr(settings, "LLM_PROVIDER", "openai")
    monkeypatch.setattr(settings, "LLM_API_KEY", "env-key")
    provider = build_provider()
    assert provider is not None
    assert provider.name == "openai"


def test_set_api_key_rebuilds_provider_and_label():
    service = EnrichmentService(provider=None)
    assert service.mode_label == "fallback"
    service.set_api_key("pasted-key")
    assert isinstance(service.provider, GeminiProvider)
    assert service.mode_label.startswith("live:")


# ------------------------------------------------------------------ API wiring
def test_scan_endpoint_forwards_api_key_header(client, insecure_tf, monkeypatch):
    """X-API-Key from the UI reaches set_api_key on the enrichment service."""
    recorded: list[str] = []

    def spy(self, api_key: str) -> None:
        # Record only: building a live provider in tests would hit the network.
        recorded.append(api_key)

    monkeypatch.setattr(EnrichmentService, "set_api_key", spy)

    files = [upload_file(insecure_tf)]
    response = client.post(
        "/api/scans", files=files, headers={"x-api-key": "ui-secret-key"}
    )
    assert response.status_code == 201, response.text
    assert recorded == ["ui-secret-key"]
    # The key itself must never appear in the response payload.
    assert "ui-secret-key" not in response.text


def test_api_key_never_persisted_in_database(client, insecure_tf, monkeypatch):
    """The pasted key must not be stored on the scan row or anywhere in the DB."""
    monkeypatch.setattr(EnrichmentService, "set_api_key", lambda self, key: None)

    files = [upload_file(insecure_tf)]
    response = client.post(
        "/api/scans", files=files, headers={"x-api-key": "do-not-store-me"}
    )
    assert response.status_code == 201, response.text
    scan_id = response.json()["id"]

    from app.db import SessionLocal

    db = SessionLocal()
    try:
        scan = db.get(__import__("app.models.scan", fromlist=["Scan"]).Scan, scan_id)
        assert scan is not None
        assert "do-not-store-me" not in (scan.label or "")
        assert "do-not-store-me" not in (scan.llm_mode or "")
        for finding in scan.findings:
            blob = " ".join(
                [
                    finding.explanation or "",
                    finding.attack_scenario or "",
                    finding.fixed_code or "",
                    finding.fix_explanation or "",
                ]
            )
            assert "do-not-store-me" not in blob
    finally:
        db.close()


def test_scan_without_header_still_works(client, insecure_tf):
    """No header → normal fallback flow (regression guard)."""
    files = [upload_file(insecure_tf)]
    response = client.post("/api/scans", files=files)
    assert response.status_code == 201, response.text
    assert response.json()["llm_mode"] == "fallback"


def test_ui_key_bypasses_stale_explanation_cache(client, insecure_tf, monkeypatch):
    """With a pasted key the scan must NOT reuse persisted fallback text.

    The DB cache can hold explanations generated without the user's key;
    priming it would silently ignore the key they just provided.
    """
    primed: list[bool] = []
    original = EnrichmentService.prime_cache_from_db

    def spy(self, db):
        primed.append(True)
        return original(self, db)

    monkeypatch.setattr(EnrichmentService, "set_api_key", lambda self, key: None)
    monkeypatch.setattr(EnrichmentService, "prime_cache_from_db", spy)

    # First scan without a key → populates the persisted cache.
    files = [upload_file(insecure_tf)]
    assert client.post("/api/scans", files=files).status_code == 201
    assert primed == [True]

    # Second scan with a key → cache priming must be skipped.
    response = client.post(
        "/api/scans", files=files, headers={"x-api-key": "ui-key"}
    )
    assert response.status_code == 201, response.text
    assert primed == [True], "UI-key scan re-primed the stale cache"


# ------------------------------------------------------------ llm_error surfacing
class _FailingProvider:
    """Live-labelled provider whose calls always fail (no network in tests)."""

    name = "fake"
    _model = "fake-model"

    async def complete_json(self, system_prompt: str, user_prompt: str) -> str:
        from app.services.llm.provider import LLMError

        raise LLMError("LLM provider returned HTTP 429: RATE_EXHAUSTED (simulated).")


class _WorkingProvider:
    """Live-labelled provider returning a valid payload for every finding."""

    name = "fake"
    _model = "fake-model"

    async def complete_json(self, system_prompt: str, user_prompt: str) -> str:
        import json as _json

        return _json.dumps(
            {
                "explanation": "Simulated Gemini explanation: this configuration is dangerous.",
                "attack_scenario": "An attacker exploits it step one. Step two they escalate.",
                "fixed_code": 'resource "aws_s3_bucket" "assets" {\n  acl = "private"\n}',
                "fix_explanation": "The ACL is now private, so anonymous reads are rejected.",
            }
        )


def test_llm_error_recorded_when_live_scan_falls_back_everywhere(client, insecure_tf, monkeypatch):
    """A live key whose calls all fail must persist the reason (key-free)."""
    monkeypatch.setattr(
        EnrichmentService,
        "set_api_key",
        lambda self, key: setattr(self, "provider", _FailingProvider()),
    )

    files = [upload_file(insecure_tf)]
    response = client.post(
        "/api/scans", files=files, headers={"x-api-key": "user-pasted-key"}
    )
    assert response.status_code == 201, response.text
    payload = response.json()

    assert payload["llm_mode"].startswith("live:"), payload["llm_mode"]
    assert payload["llm_error"], "expected a diagnostic for the fallback-only scan"
    assert "HTTP 429" in payload["llm_error"]
    assert "user-pasted-key" not in payload["llm_error"], "key leaked into llm_error"
    # Every finding fell back — provenance must agree with the story.
    sources = {f["explanation_source"] for f in payload.get("findings", [])}
    assert sources == {"fallback"}


def test_llm_error_absent_when_producer_answers(client, insecure_tf, monkeypatch):
    """Successful live scans must not carry a diagnostic."""
    monkeypatch.setattr(
        EnrichmentService,
        "set_api_key",
        lambda self, key: setattr(self, "provider", _WorkingProvider()),
    )

    files = [upload_file(insecure_tf)]
    response = client.post("/api/scans", files=files, headers={"x-api-key": "good-key"})
    assert response.status_code == 201, response.text
    payload = response.json()

    assert payload["llm_error"] is None
    sources = {f["explanation_source"] for f in payload.get("findings", [])}
    assert sources == {"llm"}


def test_llm_error_absent_on_fallback_scan_without_key(client, insecure_tf):
    """No key → normal offline flow; no misleading diagnostic."""
    files = [upload_file(insecure_tf)]
    response = client.post("/api/scans", files=files)
    assert response.status_code == 201, response.text
    assert response.json()["llm_error"] is None
