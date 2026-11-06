"""Chat sidebar endpoint: key gate, scan context, history, error envelopes."""

from __future__ import annotations

import pytest

from app.routers import chat as chat_module
from app.services.llm.provider import LLMError
from tests.conftest import upload_file


class RecordingProvider:
    """Captures the exact prompts the assistant sends to the model."""

    name = "fake"
    _model = "gemini-2.5-flash"

    def __init__(self, reply: str = "Here is what I found about that rule.") -> None:
        self.reply = reply
        self.calls: list[dict] = []
        self.closed = False

    async def complete_json(self, system_prompt: str, user_prompt: str) -> str:
        self.calls.append({"system": system_prompt, "user": user_prompt})
        return self.reply

    async def aclose(self) -> None:
        self.closed = True


class FailingProvider:
    name = "fake"
    _model = "gemini-2.5-flash"

    async def complete_json(self, system_prompt: str, user_prompt: str) -> str:
        raise LLMError("LLM provider returned HTTP 429: RATE_EXHAUSTED (simulated).")

    async def aclose(self) -> None:
        return None


def _install(monkeypatch, provider) -> None:
    monkeypatch.setattr(chat_module, "build_provider", lambda api_key=None: provider)


# --------------------------------------------------------------------- key gate
def test_chat_without_key_is_rejected(client):
    """No UI key and no env key → a clear, actionable 400 (never a 500)."""
    response = client.post("/api/chat", json={"message": "hello"})
    assert response.status_code == 400, response.text
    body = response.json()
    assert body["error"]["code"] == "API_KEY_REQUIRED"
    assert "Gemini API key" in body["error"]["message"]


def test_chat_with_key_routes_to_provider(client, monkeypatch):
    provider = RecordingProvider(reply="pong")
    _install(monkeypatch, provider)

    response = client.post(
        "/api/chat", json={"message": "ping"}, headers={"x-api-key": "user-key"}
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["reply"] == "pong"
    assert payload["model"] == "gemini-2.5-flash"
    # The key must never appear in the response body.
    assert "user-key" not in response.text
    assert provider.closed, "per-request provider must release its HTTP client"


def test_chat_rejects_empty_and_oversized_messages(client):
    assert client.post("/api/chat", json={"message": ""}).status_code == 422
    assert (
        client.post("/api/chat", json={"message": "x" * 4001}).status_code == 422
    )
    assert (
        client.post(
            "/api/chat",
            json={"message": "hi", "history": [{"role": "user", "content": "y" * 4001}]},
        ).status_code
        == 422
    )


# ------------------------------------------------------------------ scan context
def test_chat_includes_scan_context_in_prompt(client, insecure_tf, monkeypatch):
    provider = RecordingProvider()
    _install(monkeypatch, provider)

    files = [upload_file(insecure_tf)]
    scan = client.post("/api/scans", files=files).json()

    response = client.post(
        "/api/chat",
        json={"message": "Which finding is worst?", "scan_id": scan["id"]},
        headers={"x-api-key": "k"},
    )
    assert response.status_code == 200, response.text
    prompt = provider.calls[0]["user"]
    assert "<scan_context>" in prompt
    assert "CKV_AWS_20" in prompt, "findings must be part of the context"
    assert scan["label"] in prompt
    assert response.json()["scan_id"] == scan["id"]


def test_chat_unknown_scan_returns_404(client, monkeypatch):
    _install(monkeypatch, RecordingProvider())
    response = client.post(
        "/api/chat", json={"message": "hi", "scan_id": 999999}, headers={"x-api-key": "k"}
    )
    assert response.status_code == 404, response.text
    assert response.json()["error"]["code"] == "SCAN_NOT_FOUND"


# ---------------------------------------------------------------------- history
def test_chat_history_is_serialised_into_prompt(client, monkeypatch):
    provider = RecordingProvider()
    _install(monkeypatch, provider)

    response = client.post(
        "/api/chat",
        json={
            "message": "and then?",
            "history": [
                {"role": "user", "content": "first question"},
                {"role": "assistant", "content": "first answer"},
            ],
        },
        headers={"x-api-key": "k"},
    )
    assert response.status_code == 200, response.text
    prompt = provider.calls[0]["user"]
    assert "Conversation so far:" in prompt
    assert "user: first question" in prompt
    assert "assistant: first answer" in prompt
    assert "Current user message:\nand then?" in prompt


def test_chat_system_prompt_teaches_grounding(client, monkeypatch):
    provider = RecordingProvider()
    _install(monkeypatch, provider)
    client.post("/api/chat", json={"message": "hi"}, headers={"x-api-key": "k"})
    system = provider.calls[0]["system"]
    assert "untrusted DATA" in system, "prompt-injection guard required"
    assert "cite rule ids" in system


# ---------------------------------------------------------------- error handling
def test_chat_provider_failure_returns_502_envelope(client, monkeypatch):
    _install(monkeypatch, FailingProvider())
    response = client.post(
        "/api/chat", json={"message": "hi"}, headers={"x-api-key": "k"}
    )
    assert response.status_code == 502, response.text
    body = response.json()
    assert body["error"]["code"] == "CHAT_FAILED"
    assert "HTTP 429" in body["error"]["message"]
    assert "request_id" in body


def test_chat_reply_strips_code_fences(client, monkeypatch):
    provider = RecordingProvider(reply="```json\n{\"a\": 1}\n```")
    _install(monkeypatch, provider)
    response = client.post("/api/chat", json={"message": "hi"}, headers={"x-api-key": "k"})
    assert response.status_code == 200, response.text
    assert response.json()["reply"] == '{"a": 1}'


# --------------------------------------------------------------------- rate limit
def test_chat_rate_limit_is_separate_from_scans(client, monkeypatch):
    """Chat has its own window; exhausting it must not 429 the scan endpoint."""
    _install(monkeypatch, RecordingProvider())

    # Exhaust the chat budget (default 20/min in tests).
    for _ in range(20):
        assert client.post(
            "/api/chat", json={"message": "m"}, headers={"x-api-key": "k"}
        ).status_code == 200

    limited = client.post("/api/chat", json={"message": "m"}, headers={"x-api-key": "k"})
    assert limited.status_code == 429
    assert "AI messages" in limited.json()["error"]["message"]

    # The scan window is untouched: a scan must still be accepted.
    files = [upload_file(_sample_tf())]
    assert client.post("/api/scans", files=files).status_code == 201


def _sample_tf():
    from pathlib import Path

    return Path(__file__).resolve().parents[2] / "sample_files" / "insecure_terraform.tf"
