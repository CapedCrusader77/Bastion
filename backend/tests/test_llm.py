"""LLM enrichment tests: mocked provider, retry, cache, fallback quality."""

from __future__ import annotations

import json

import pytest

from app.models.enums import ExplanationSource, FileType, Severity
from app.schemas.finding import LLMEnrichment, ScannerFinding
from app.services.llm.enricher import EnrichmentService, snippet_hash
from app.services.llm.fallback import RULES, enrich_fallback
from app.services.llm.fixers import (
    KUBERNETES_FIXERS,
    TERRAFORM_FIXERS,
    build_fixed_code,
    has_dedicated_fixer,
)
from app.services.llm.provider import BaseLLMProvider, coerce_json_object

VALID_PAYLOAD = {
    "explanation": "This bucket is readable by anyone on the internet, so secrets leak.",
    "attack_scenario": "An attacker lists the bucket and downloads every object. They reuse "
    "the leaked credentials against other systems.",
    "fixed_code": 'resource "aws_s3_bucket" "assets" {\n  acl = "private"\n}',
    "fix_explanation": "The ACL is now private, so anonymous reads are rejected.",
}


class FakeProvider(BaseLLMProvider):
    """Test double returning scripted responses."""

    name = "fake"

    def __init__(self, responses: list[str]) -> None:
        self.responses = responses
        self.calls: list[str] = []

    async def complete_json(self, system_prompt: str, user_prompt: str) -> str:
        self.calls.append(user_prompt)
        index = min(len(self.calls) - 1, len(self.responses) - 1)
        return self.responses[index]


def _finding(rule_id: str = "CKV_AWS_20", file_type: FileType = FileType.TERRAFORM) -> ScannerFinding:
    return ScannerFinding(
        file_name="main.tf" if file_type is FileType.TERRAFORM else "pod.yaml",
        line_start=1,
        line_end=4,
        severity=Severity.CRITICAL,
        rule_id=rule_id,
        title="Public bucket",
        resource="aws_s3_bucket.assets",
        code_snippet='resource "aws_s3_bucket" "assets" {\n  acl = "public-read"\n}',
        file_type=file_type,
    )


# --------------------------------------------------------------------------- provider
def test_coerce_json_handles_markdown_fences():
    raw = '```json\n{"a": 1}\n```'
    assert coerce_json_object(raw) == {"a": 1}


def test_coerce_json_handles_surrounding_prose():
    raw = 'Here is the JSON:\n{"a": {"b": 2}}\nHope this helps!'
    assert coerce_json_object(raw) == {"a": {"b": 2}}


def test_coerce_json_rejects_non_json():
    with pytest.raises(Exception):
        coerce_json_object("no json here at all")


# ------------------------------------------------------------------------ enrichment
@pytest.mark.asyncio
async def test_valid_llm_output_is_used():
    provider = FakeProvider([json.dumps(VALID_PAYLOAD)])
    service = EnrichmentService(provider=provider)
    result = await service.enrich_all([_finding()])

    assert result[0].source is ExplanationSource.LLM
    assert result[0].payload.explanation == VALID_PAYLOAD["explanation"]
    assert result[0].payload.attack_scenario.startswith("An attacker lists")
    assert result[0].payload.fixed_code == VALID_PAYLOAD["fixed_code"]


@pytest.mark.asyncio
async def test_invalid_output_retries_once_then_succeeds():
    provider = FakeProvider(["not json at all", json.dumps(VALID_PAYLOAD)])
    service = EnrichmentService(provider=provider)
    result = await service.enrich_all([_finding()])

    assert len(provider.calls) == 2  # original attempt + repair retry
    assert "Return ONLY a valid JSON object" in provider.calls[1]
    assert result[0].source is ExplanationSource.LLM
    assert result[0].payload.explanation == VALID_PAYLOAD["explanation"]


@pytest.mark.asyncio
async def test_invalid_output_twice_falls_back_deterministically():
    provider = FakeProvider(["nope", "still nope"])
    service = EnrichmentService(provider=provider)
    result = await service.enrich_all([_finding("CKV_AWS_20")])

    assert len(provider.calls) == 2
    assert result[0].source is ExplanationSource.FALLBACK
    assert result[0].payload.explanation == RULES["CKV_AWS_20"].explanation
    assert result[0].payload.fixed_code.strip()


@pytest.mark.asyncio
async def test_unchanged_fixed_code_is_rejected():
    payload = dict(VALID_PAYLOAD)
    payload["fixed_code"] = _finding().code_snippet  # model returned the vulnerable code
    provider = FakeProvider([json.dumps(payload), json.dumps(payload)])
    service = EnrichmentService(provider=provider)
    result = await service.enrich_all([_finding()])

    assert result[0].source is ExplanationSource.FALLBACK
    assert result[0].payload.fixed_code != _finding().code_snippet


@pytest.mark.asyncio
async def test_cache_hit_avoids_second_llm_call():
    provider = FakeProvider([json.dumps(VALID_PAYLOAD)])
    service = EnrichmentService(provider=provider)
    finding = _finding()

    first = await service.enrich_all([finding])
    second = await service.enrich_all([finding])

    assert first[0].source is ExplanationSource.LLM
    assert second[0].source is ExplanationSource.CACHE
    assert len(provider.calls) == 1


@pytest.mark.asyncio
async def test_no_provider_uses_fallback_for_every_finding():
    service = EnrichmentService(provider=None)
    findings = [_finding("CKV_AWS_20"), _finding("CKV_K8S_16", FileType.KUBERNETES)]
    results = await service.enrich_all(findings)

    assert all(item.source is ExplanationSource.FALLBACK for item in results)
    for item in results:
        assert len(item.payload.explanation) > 40
        assert item.payload.attack_scenario.count(".") >= 2  # 2-3 sentences
        assert item.payload.fixed_code.strip()
        assert item.payload.fix_explanation.strip()


@pytest.mark.asyncio
async def test_concurrent_enrichment_respects_order():
    service = EnrichmentService(provider=None)
    findings = [_finding(rule) for rule in ("CKV_AWS_20", "CKV_AWS_17", "CKV_K8S_16")]
    results = await service.enrich_all(findings)
    assert [item.finding.rule_id for item in results] == [f.rule_id for f in findings]


def test_snippet_hash_is_stable_and_sensitive():
    assert snippet_hash("A", "code") == snippet_hash("A", "code")
    # Surrounding whitespace is normalised on purpose: re-indenting a snippet must
    # not invalidate the cache.
    assert snippet_hash("A", "code") == snippet_hash("A", "  code\n")
    # Different rule or different content must miss the cache.
    assert snippet_hash("A", "code") != snippet_hash("B", "code")
    assert snippet_hash("A", "code1") != snippet_hash("A", "code2")


# ---------------------------------------------------------------------------- fallback
def test_every_documented_rule_has_knowledge():
    for rule_id in ("CKV_AWS_20", "CKV_AWS_17", "CKV_AWS_16", "CKV_K8S_16", "CKV_K8S_23",
                    "CKV_K8S_12", "CKV_K8S_28"):
        assert rule_id in RULES
        assert has_dedicated_fixer(rule_id, FileType.KUBERNETES if rule_id.startswith("CKV_K8S")
                                   else FileType.TERRAFORM)


def test_unknown_rule_still_gets_a_complete_explanation():
    payload = enrich_fallback(_finding("CKV_TOTALLY_UNKNOWN"))
    assert isinstance(payload, LLMEnrichment)
    assert payload.explanation and payload.attack_scenario
    assert payload.fixed_code.strip()


def test_k8s_fix_is_valid_yaml_and_hardens_the_pod():
    import yaml

    snippet = (
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\nspec:\n  containers:\n"
        "    - name: app\n      image: nginx:latest\n      securityContext:\n"
        "        privileged: true\n"
    )
    fixed = build_fixed_code("CKV_K8S_16", snippet, FileType.KUBERNETES)
    doc = yaml.safe_load(fixed)
    assert doc["spec"]["containers"][0]["securityContext"]["privileged"] is False


def test_terraform_fixers_change_the_attribute():
    snippet = 'resource "aws_db_instance" "db" {\n  publicly_accessible = true\n}'
    fixed = build_fixed_code("CKV_AWS_17", snippet, FileType.TERRAFORM)
    assert "publicly_accessible = false" in fixed
    assert "publicly_accessible = true" not in fixed


def test_all_k8s_fixers_produce_loadable_yaml():
    import yaml

    snippet = (
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\nspec:\n  containers:\n"
        "    - name: app\n      image: app:1.0\n"
    )
    for rule_id in KUBERNETES_FIXERS:
        fixed = build_fixed_code(rule_id, snippet, FileType.KUBERNETES)
        assert yaml.safe_load(fixed) is not None, rule_id


def test_all_terraform_fixers_return_changed_code():
    snippet = (
        'resource "aws_s3_bucket" "assets" {\n  bucket = "b"\n  acl    = "public-read"\n}\n'
    )
    for rule_id in TERRAFORM_FIXERS:
        fixed = build_fixed_code(rule_id, snippet, FileType.TERRAFORM)
        assert fixed.strip(), rule_id
        assert fixed.strip() != snippet.strip(), rule_id
