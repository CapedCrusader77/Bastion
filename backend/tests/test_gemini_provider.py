"""Gemini provider reliability: thinking off, token floor, retries, diagnostics.

The free-tier failure mode this file guards against: thinking tokens ate the
``maxOutputTokens`` budget, the JSON answer was truncated, every repair failed
the same way, and a scan with a key silently produced fallback-only results.
"""

from __future__ import annotations

import copy
import json

import pytest

from app.services.llm.provider import GeminiProvider, LLMError

MODEL = "gemini-2.5-flash"
BASE = "https://gemini.invalid/v1beta/models"


class StubResponse:
    """Minimal httpx.Response stand-in."""

    def __init__(self, status_code: int, body: dict | None = None, text: str | None = None,
                 headers: dict | None = None) -> None:
        self.status_code = status_code
        self._body = body
        self.text = text if text is not None else (json.dumps(body) if body is not None else "")
        self.headers = headers or {}

    def json(self) -> dict:
        if self._body is None:
            raise ValueError("no json body")
        return self._body


class StubClient:
    """Records every POST and replays scripted responses (last one repeats)."""

    is_closed = False

    def __init__(self, responses: list[StubResponse]) -> None:
        self._responses = responses
        self.calls: list[dict] = []

    async def post(self, url: str, json: dict | None = None, headers: dict | None = None) -> StubResponse:
        # Deep-copy like httpx does when serialising: later mutations of the
        # caller's payload must not rewrite what was actually sent.
        self.calls.append({"url": url, "json": copy.deepcopy(json), "headers": dict(headers or {})})
        if len(self._responses) > 1:
            return self._responses.pop(0)
        return self._responses[0]


def _provider(client: StubClient, api_key: str = "SECRET-KEY-123") -> GeminiProvider:
    provider = GeminiProvider(
        api_key=api_key,
        model=MODEL,
        base_url=BASE,
        timeout=5.0,
        max_tokens=900,  # deliberately small: the floor must kick in
        temperature=0.2,
    )
    provider._client = client  # type: ignore[assignment]
    return provider


def _ok(text: str) -> StubResponse:
    return StubResponse(
        200,
        {"candidates": [{"content": {"parts": [{"text": text}]}, "finishReason": "STOP"}]},
    )


# ------------------------------------------------------------------ request shape
@pytest.mark.asyncio
async def test_payload_disables_thinking_and_floors_output_tokens():
    client = StubClient([_ok('{"ok": true}')])
    provider = _provider(client)

    await provider.complete_json("sys", "user")

    call = client.calls[0]
    config = call["json"]["generationConfig"]
    assert config["thinkingConfig"] == {"thinkingBudget": 0}, "thinking must be disabled"
    assert config["maxOutputTokens"] >= 4096, "900 tokens truncates the JSON answer"
    # Key travels in a header, never in the URL.
    assert call["headers"]["x-goog-api-key"] == "SECRET-KEY-123"
    assert "SECRET-KEY-123" not in call["url"]
    assert call["url"] == f"{BASE}/{MODEL}:generateContent"
    assert call["json"]["systemInstruction"]["parts"][0]["text"] == "sys"


@pytest.mark.asyncio
async def test_skips_thought_parts_and_returns_answer_text():
    body = {
        "candidates": [
            {
                "content": {
                    "parts": [
                        {"text": "internal reasoning...", "thought": True},
                        {"text": '{"explanation": "real answer"}'},
                    ]
                },
                "finishReason": "STOP",
            }
        ]
    }
    client = StubClient([StubResponse(200, body)])
    provider = _provider(client)

    text = await provider.complete_json("sys", "user")
    assert text == '{"explanation": "real answer"}'


@pytest.mark.asyncio
async def test_no_candidates_raises_with_block_reason():
    body = {"promptFeedback": {"blockReason": "SAFETY"}, "candidates": []}
    client = StubClient([StubResponse(200, body)])
    provider = _provider(client)

    with pytest.raises(LLMError, match="no candidates"):
        await provider.complete_json("sys", "user")


# ------------------------------------------------------------------- rate limits
@pytest.mark.asyncio
async def test_rate_limit_retries_then_succeeds(monkeypatch):
    sleeps: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)

    monkeypatch.setattr("app.services.llm.provider.asyncio.sleep", fake_sleep)

    client = StubClient(
        [
            StubResponse(429, {"error": {"message": "RESOURCE_EXHAUSTED"}}),
            _ok('{"ok": true}'),
        ]
    )
    provider = _provider(client)

    text = await provider.complete_json("sys", "user")
    assert text == '{"ok": true}'
    assert len(client.calls) == 2, "429 must be retried"
    assert sleeps == [2.0]


@pytest.mark.asyncio
async def test_rate_limit_gives_up_after_three_attempts(monkeypatch):
    async def fake_sleep(seconds: float) -> None:
        return None

    monkeypatch.setattr("app.services.llm.provider.asyncio.sleep", fake_sleep)

    client = StubClient([StubResponse(429, {"error": {"message": "RATE_LIMITED"}})])
    provider = _provider(client)

    with pytest.raises(LLMError, match="HTTP 429"):
        await provider.complete_json("sys", "user")
    assert len(client.calls) == 3, "bounded retries: never more than three attempts"


@pytest.mark.asyncio
async def test_retry_after_header_is_honoured(monkeypatch):
    sleeps: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)

    monkeypatch.setattr("app.services.llm.provider.asyncio.sleep", fake_sleep)

    client = StubClient(
        [
            StubResponse(429, {"error": {"message": "slow down"}}, headers={"Retry-After": "7"}),
            _ok('{"ok": true}'),
        ]
    )
    provider = _provider(client)

    await provider.complete_json("sys", "user")
    assert sleeps == [7.0]


# ----------------------------------------------------------------- error surfacing
@pytest.mark.asyncio
async def test_error_detail_is_surfaced_and_key_scrubbed():
    # The provider echoes the key in its error body; we must never repeat it.
    body = {"error": {"message": "API key not valid: SECRET-KEY-123 passed"}}
    client = StubClient([StubResponse(400, body)])
    provider = _provider(client)

    with pytest.raises(LLMError) as exc_info:
        await provider.complete_json("sys", "user")

    assert "HTTP 400" in exc_info.value.message
    assert "API key not valid" in exc_info.value.message, "surface the real reason"
    assert "SECRET-KEY-123" not in exc_info.value.message, "key leaked into the error"


@pytest.mark.asyncio
async def test_thinking_config_rejected_retries_without_it():
    rejected = StubResponse(
        400, {"error": {"message": "thinkingBudget is not supported for this model"}}
    )
    client = StubClient([rejected, _ok('{"ok": true}')])
    provider = _provider(client)

    text = await provider.complete_json("sys", "user")
    assert text == '{"ok": true}'
    assert len(client.calls) == 2
    assert "thinkingConfig" not in client.calls[1]["json"]["generationConfig"]
    assert "thinkingConfig" in client.calls[0]["json"]["generationConfig"]
