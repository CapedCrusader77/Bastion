"""Pydantic v2 schemas for the scanner contract and enriched findings."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models.enums import ExplanationSource, FileType, Severity


class ScannerFinding(BaseModel):
    """The fixed scanner contract. Do not add/rename fields."""

    model_config = ConfigDict(extra="ignore")

    file_name: str = Field(min_length=1, max_length=255)
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    severity: Severity
    rule_id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=300)
    resource: str = Field(default="", max_length=300)
    code_snippet: str = ""
    file_type: FileType

    @field_validator("severity", mode="before")
    @classmethod
    def _upper_severity(cls, value: object) -> object:
        # Scanners sometimes emit lowercase severities; normalise instead of failing.
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @field_validator("file_type", mode="before")
    @classmethod
    def _normalise_file_type(cls, value: object) -> object:
        if isinstance(value, str):
            lowered = value.strip().lower()
            if lowered in {"tf", "hcl", "terraform", "terraform_plan"}:
                return FileType.TERRAFORM.value
            if lowered in {"k8s", "kubernetes", "yaml", "yml", "helm"}:
                return FileType.KUBERNETES.value
        return value

    @model_validator(mode="after")
    def _order_lines(self) -> "ScannerFinding":
        if self.line_end < self.line_start:
            self.line_end = self.line_start
        return self


class LLMEnrichment(BaseModel):
    """Strict JSON payload we require from the LLM (or the fallback KB)."""

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)

    explanation: str = Field(min_length=10, max_length=2000)
    attack_scenario: str = Field(min_length=10, max_length=1200)
    fixed_code: str = Field(min_length=1, max_length=8000)
    fix_explanation: str = Field(min_length=5, max_length=1200)


class FindingOut(BaseModel):
    """Enriched finding returned by the API."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    file_name: str
    file_type: FileType
    line_start: int
    line_end: int
    severity: Severity
    rule_id: str
    title: str
    resource: str
    code_snippet: str
    original_code: str
    explanation: str
    attack_scenario: str
    fixed_code: str
    fix_explanation: str
    explanation_source: ExplanationSource
    created_at: datetime
