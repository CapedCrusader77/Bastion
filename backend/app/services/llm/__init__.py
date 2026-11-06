"""LLM enrichment package."""

from app.services.llm.enricher import EnrichedFinding, EnrichmentService, snippet_hash
from app.services.llm.fallback import RULES, RuleKnowledge, enrich_fallback
from app.services.llm.fixers import build_fixed_code, has_dedicated_fixer
from app.services.llm.provider import (
    AnthropicProvider,
    BaseLLMProvider,
    LLMError,
    OpenAICompatibleProvider,
    build_provider,
    coerce_json_object,
)

__all__ = [
    "EnrichmentService",
    "EnrichedFinding",
    "snippet_hash",
    "enrich_fallback",
    "RULES",
    "RuleKnowledge",
    "build_fixed_code",
    "has_dedicated_fixer",
    "build_provider",
    "coerce_json_object",
    "BaseLLMProvider",
    "OpenAICompatibleProvider",
    "AnthropicProvider",
    "LLMError",
]
