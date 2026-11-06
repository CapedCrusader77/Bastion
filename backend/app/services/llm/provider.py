"""Provider-agnostic LLM client.

Two thin adapters are supported - any OpenAI-compatible chat completions endpoint
(OpenAI, Azure, Groq, Together, Ollama, vLLM, ...) and Anthropic's messages API.
Everything (model, key, base URL, timeouts) comes from the environment; there is
no default key and no key is ever logged.
"""

from __future__ import annotations

import asyncio
import json
from abc import ABC, abstractmethod
from typing import Any

import httpx

from app.core.config import settings
from app.core.errors import AppError
from app.core.logging import get_logger

logger = get_logger(__name__)


class LLMError(AppError):
    """Raised when the upstream model cannot produce a usable answer."""

    status_code = 502
    code = "LLM_FAILED"


class BaseLLMProvider(ABC):
    """Minimal async chat interface."""

    name: str = "base"

    @abstractmethod
    async def complete_json(self, system_prompt: str, user_prompt: str) -> str:
        """Return the raw assistant message content (expected to be JSON)."""

    async def aclose(self) -> None:  # pragma: no cover - optional hook
        return None


class OpenAICompatibleProvider(BaseLLMProvider):
    """POST {base_url}/chat/completions with JSON response mode."""

    name = "openai"

    def __init__(
        self,
        api_key: str,
        model: str,
        base_url: str,
        timeout: float,
        max_tokens: int,
        temperature: float,
    ) -> None:
        self._api_key = api_key
        self._model = model
        self._url = base_url.rstrip("/") + "/chat/completions"
        self._timeout = timeout
        self._max_tokens = max_tokens
        self._temperature = temperature
        self._client: httpx.AsyncClient | None = None

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(timeout=self._timeout)
        return self._client

    async def complete_json(self, system_prompt: str, user_prompt: str) -> str:
        payload: dict[str, Any] = {
            "model": self._model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": self._temperature,
            "max_tokens": self._max_tokens,
            "response_format": {"type": "json_object"},
        }
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        try:
            response = await self._get_client().post(self._url, json=payload, headers=headers)
        except httpx.HTTPError as exc:
            raise LLMError(f"LLM request failed: {exc.__class__.__name__}") from exc

        if response.status_code >= 400:
            # Body is not echoed to the client: it can contain request fragments.
            logger.error(
                "llm_http_error",
                extra={"fields": {"status": response.status_code, "provider": self.name}},
            )
            raise LLMError(f"LLM provider returned HTTP {response.status_code}.")

        try:
            data = response.json()
            return str(data["choices"][0]["message"]["content"])
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise LLMError("LLM provider returned an unexpected response shape.") from exc

    async def aclose(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()


class AnthropicProvider(BaseLLMProvider):
    """POST {base_url}/messages (Anthropic messages API)."""

    name = "anthropic"

    def __init__(
        self,
        api_key: str,
        model: str,
        base_url: str,
        timeout: float,
        max_tokens: int,
        temperature: float,
    ) -> None:
        self._api_key = api_key
        self._model = model
        self._url = base_url.rstrip("/") + "/messages"
        self._timeout = timeout
        self._max_tokens = max_tokens
        self._temperature = temperature
        self._client: httpx.AsyncClient | None = None

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(timeout=self._timeout)
        return self._client

    async def complete_json(self, system_prompt: str, user_prompt: str) -> str:
        payload = {
            "model": self._model,
            "max_tokens": self._max_tokens,
            "temperature": self._temperature,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        headers = {
            "x-api-key": self._api_key,
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        }
        try:
            response = await self._get_client().post(self._url, json=payload, headers=headers)
        except httpx.HTTPError as exc:
            raise LLMError(f"LLM request failed: {exc.__class__.__name__}") from exc

        if response.status_code >= 400:
            logger.error(
                "llm_http_error",
                extra={"fields": {"status": response.status_code, "provider": self.name}},
            )
            raise LLMError(f"LLM provider returned HTTP {response.status_code}.")

        try:
            data = response.json()
            blocks = data.get("content") or []
            text = "".join(
                block.get("text", "") for block in blocks if isinstance(block, dict)
            )
            if not text:
                raise KeyError("content")
            return text
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise LLMError("LLM provider returned an unexpected response shape.") from exc

    async def aclose(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()


class GeminiProvider(BaseLLMProvider):
    """POST {base_url}/{model}:generateContent (Google Gemini API).

    Two details matter for reliability on the free tier:

    * **Thinking is disabled** (``thinkingConfig.thinkingBudget: 0``). On
      Gemini 2.5 models thinking tokens share the ``maxOutputTokens`` budget;
      with a small limit the JSON answer was truncated mid-object, every
      repair attempt failed the same way, and all findings silently fell back
      to the knowledge base. Structured extraction needs no reasoning, so we
      turn it off and floor the output budget at 4096 tokens.
    * **429/503 are retried** with backoff (honouring ``Retry-After``): the
      free tier allows ~15 requests/min and a 13-finding scan plus repair
      retries can trip it.
    """

    name = "gemini"

    # Statuses worth retrying: rate limit and transient overload.
    _RETRYABLE = (429, 503)
    # Floor for maxOutputTokens even when the env sets something smaller.
    _MIN_OUTPUT_TOKENS = 4096

    def __init__(
        self,
        api_key: str,
        model: str,
        base_url: str,
        timeout: float,
        max_tokens: int,
        temperature: float,
    ) -> None:
        self._api_key = api_key
        self._model = model
        # Gemini's base URL is the models endpoint root; the model name goes
        # in the path (the key travels in a header, never in the URL).
        self._base = base_url.rstrip("/")
        self._timeout = timeout
        self._max_tokens = max_tokens
        self._temperature = temperature
        self._client: httpx.AsyncClient | None = None

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(timeout=self._timeout)
        return self._client

    def _scrub(self, text: str) -> str:
        """Redact the API key wherever it might otherwise leak into logs/errors."""
        if self._api_key and self._api_key in text:
            return text.replace(self._api_key, "***")
        return text

    @staticmethod
    def _error_detail(response: httpx.Response) -> str:
        """Best-effort extraction of the provider's human-readable error message."""
        try:
            body = response.json()
            message = body.get("error", {}).get("message", "")  # type: ignore[union-attr]
            return str(message)[:300]
        except (ValueError, AttributeError, TypeError):
            return ""

    async def _post_with_rate_retry(
        self, url: str, payload: dict[str, Any], headers: dict[str, str]
    ) -> httpx.Response:
        """POST with bounded retries on 429/503.

        Honours the ``Retry-After`` header when the API sends one, otherwise
        backs off exponentially (2s → 4s). At most three attempts so a scan
        never stalls indefinitely on a rate limit.
        """
        delay = 2.0
        response: httpx.Response | None = None
        for attempt in range(3):
            try:
                response = await self._get_client().post(url, json=payload, headers=headers)
            except httpx.HTTPError as exc:
                raise LLMError(f"LLM request failed: {exc.__class__.__name__}") from exc
            if response.status_code not in self._RETRYABLE or attempt == 2:
                return response
            retry_after = response.headers.get("Retry-After", "")
            wait = min(float(retry_after), 30.0) if retry_after.isdigit() else delay
            logger.warning(
                "llm_rate_limited",
                extra={
                    "fields": {
                        "status": response.status_code,
                        "attempt": attempt + 1,
                        "wait_s": wait,
                        "provider": self.name,
                    }
                },
            )
            await asyncio.sleep(wait)
            delay = min(delay * 2, 8.0)
        return response  # pragma: no cover - loop always returns on last attempt

    async def complete_json(self, system_prompt: str, user_prompt: str) -> str:
        # Gemini expects systemInstruction separate from messages.
        payload: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [
                {
                    "role": "user",
                    "parts": [{"text": user_prompt}],
                }
            ],
            "generationConfig": {
                "temperature": self._temperature,
                "maxOutputTokens": max(self._max_tokens, self._MIN_OUTPUT_TOKENS),
                "thinkingConfig": {"thinkingBudget": 0},
            },
        }
        # Auth via header (not ?key= query param) so the key can never appear
        # in URLs, access logs or proxy traces.
        url = f"{self._base}/{self._model}:generateContent"
        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": self._api_key,
        }
        response = await self._post_with_rate_retry(url, payload, headers)

        # Some models reject thinkingBudget=0; retry once without the field so
        # a config difference degrades to "thinking on" instead of failing.
        if response.status_code == 400 and "thinking" in response.text.lower():
            logger.info(
                "llm_thinking_config_rejected",
                extra={"fields": {"provider": self.name}},
            )
            payload["generationConfig"].pop("thinkingConfig", None)
            response = await self._post_with_rate_retry(url, payload, headers)

        if response.status_code >= 400:
            detail = self._scrub(self._error_detail(response))
            logger.error(
                "llm_http_error",
                extra={
                    "fields": {
                        "status": response.status_code,
                        "provider": self.name,
                        "detail": self._scrub(response.text)[:400],
                    }
                },
            )
            suffix = f": {detail}" if detail else "."
            raise LLMError(f"LLM provider returned HTTP {response.status_code}{suffix}")

        try:
            data = response.json()
        except ValueError as exc:
            raise LLMError("LLM provider returned a non-JSON response.") from exc

        candidates = data.get("candidates") or []
        if not candidates:
            feedback = data.get("promptFeedback") or {}
            block = feedback.get("blockReason") or ""
            blocked = f" (blocked: {block})" if block else ""
            raise LLMError(f"LLM provider returned no candidates{blocked}.")

        candidate = candidates[0] or {}
        content = candidate.get("content") or {}
        # Skip thought parts if the model ever includes them in the answer.
        parts = [
            part
            for part in (content.get("parts") or [])
            if isinstance(part, dict) and not part.get("thought")
        ]
        text = "".join(part.get("text", "") for part in parts)
        if not text:
            finish = candidate.get("finishReason") or "unknown"
            raise LLMError(f"LLM provider returned empty text (finishReason={finish}).")
        if candidate.get("finishReason") == "MAX_TOKENS":
            logger.warning(
                "llm_output_truncated",
                extra={"fields": {"provider": self.name}},
            )
        return text

    async def aclose(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()


def build_provider(
    api_key: str | None = None,
    model: str | None = None,
    provider: str | None = None,
) -> BaseLLMProvider | None:
    """Create the configured provider, or ``None`` when no key is available.

    ``api_key`` / ``model`` / ``provider`` override the environment values so a
    per-request key from the UI can be used without persisting it. A key passed
    explicitly is treated as a Gemini key when no provider is configured, which
    matches the "paste your free Gemini key" flow in the dashboard.
    """
    provider_name = provider or settings.LLM_PROVIDER
    key = api_key or settings.LLM_API_KEY
    if api_key and provider is None and provider_name == "none":
        # Dashboard flow: the user pasted a Gemini key but the server env has
        # no provider configured. Use Gemini for this request only.
        provider_name = "gemini"
    if not key or provider_name == "none":
        return None

    if provider_name == "gemini":
        model_name = model or settings.LLM_GEMINI_MODEL
        base_url = settings.LLM_GEMINI_BASE_URL
    else:
        model_name = model or settings.LLM_MODEL
        base_url = settings.LLM_BASE_URL

    common = {
        "api_key": key,
        "model": model_name,
        "base_url": base_url,
        "timeout": settings.LLM_TIMEOUT_SECONDS,
        "max_tokens": settings.LLM_MAX_TOKENS,
        "temperature": settings.LLM_TEMPERATURE,
    }
    if provider_name == "anthropic":
        return AnthropicProvider(**common)
    if provider_name == "gemini":
        return GeminiProvider(**common)
    return OpenAICompatibleProvider(**common)


def coerce_json_object(raw: str) -> dict[str, Any]:
    """Best-effort extraction of a JSON object from a model response.

    Handles ```json fences, leading prose and trailing commentary, which are the
    usual ways a model breaks JSON-only output.
    """
    text = raw.strip()
    if text.startswith("```"):
        text = text.split("```")[1] if "```" in text[3:] else text.lstrip("`")
        if text.lower().startswith("json"):
            text = text[4:]
        text = text.strip()
        if text.endswith("```"):
            text = text[:-3].strip()

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        start = text.find("{")
        end = text.rfind("}")
        if start == -1 or end <= start:
            raise LLMError("Model did not return a JSON object.")
        try:
            parsed = json.loads(text[start : end + 1])
        except json.JSONDecodeError as exc:
            raise LLMError("Model returned malformed JSON.") from exc

    if not isinstance(parsed, dict):
        raise LLMError("Model returned JSON that is not an object.")
    return parsed
