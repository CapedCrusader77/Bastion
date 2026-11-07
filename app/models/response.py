"""Response models defining the API contract between Person 1 and Person 2."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class ScanSummary(BaseModel):
    """Aggregate breakdown of findings by severity."""
    total_findings: int = Field(default=0, description="Total number of failed checks")
    critical: int = Field(default=0, description="Count of CRITICAL severity findings")
    high: int = Field(default=0, description="Count of HIGH severity findings")
    medium: int = Field(default=0, description="Count of MEDIUM severity findings")
    low: int = Field(default=0, description="Count of LOW severity findings")
    unknown: int = Field(default=0, description="Count of UNKNOWN severity findings")


class Finding(BaseModel):
    """Normalized security finding matching the interface specification."""
    rule_id: str = Field(description="Unique scanner rule identifier, e.g. CKV_AWS_20")
    severity: str = Field(description="Normalized severity: CRITICAL, HIGH, MEDIUM, LOW, or UNKNOWN")
    file: Optional[str] = Field(default=None, description="Sanitized relative filename where the issue occurs")
    line: Optional[int] = Field(default=None, description="Line number of the misconfiguration if available")
    resource: Optional[str] = Field(default=None, description="Target resource identifier, e.g. aws_s3_bucket.my_bucket")
    title: Optional[str] = Field(default=None, description="Short human-readable title of the rule check")
    description: Optional[str] = Field(default=None, description="Detailed explanation or scanner guideline")
    check_result: str = Field(default="FAILED", description="Status of the check (FAILED, PASSED)")
    scanner: str = Field(default="checkov", description="Name of the underlying scanning engine")
    original_finding: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Preserved raw scanner finding for Person 2's AI module to generate rich remediation advice"
    )
    # Fields for full interoperability with Person 2's ScannerFinding contract
    file_name: Optional[str] = Field(default=None, description="Alias for file matching Person 2 schema")
    line_start: Optional[int] = Field(default=None, description="Start line matching Person 2 schema")
    line_end: Optional[int] = Field(default=None, description="End line matching Person 2 schema")
    code_snippet: Optional[str] = Field(default="", description="Code snippet matching Person 2 schema")
    file_type: Optional[str] = Field(default=None, description="Framework/file type matching Person 2 schema")


class ScanResponse(BaseModel):
    """Top-level scan response contract returned to the client and Person 2."""
    scan_id: str = Field(description="Unique UUID identifying this scan execution")
    filename: str = Field(description="Sanitized name of the uploaded infrastructure file")
    framework: str = Field(description="Framework evaluated (e.g. terraform, kubernetes)")
    status: str = Field(description="Execution status: 'completed' or 'failed'")
    summary: ScanSummary = Field(description="Count of findings by severity level")
    findings: List[Finding] = Field(default_factory=list, description="List of normalized security findings")
    errors: List[str] = Field(default_factory=list, description="Non-fatal scanner warnings or error messages")


class HealthResponse(BaseModel):
    """Health status and scanner availability report."""
    status: str = Field(default="healthy", description="Application operational status")
    scanner_available: bool = Field(description="Whether the Checkov scanning engine is operational")
    checkov_version: Optional[str] = Field(default=None, description="Installed Checkov version")
    supported_frameworks: List[str] = Field(
        default_factory=lambda: ["terraform", "kubernetes"],
        description="Supported IaC frameworks"
    )
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="UTC timestamp of the health check"
    )


class RuleInfo(BaseModel):
    """Metadata describing a scanner security rule."""
    rule_id: str
    framework: str
    title: str
    description: Optional[str] = None
    severity: Optional[str] = None


class RulesResponse(BaseModel):
    """Capabilities and security rules overview."""
    scanner: str = "checkov"
    version: Optional[str] = None
    supported_frameworks: List[str] = ["terraform", "kubernetes"]
    supported_file_extensions: List[str] = [".tf", ".tfvars", ".yaml", ".yml"]
    severity_levels: List[str] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
    sample_rules: List[RuleInfo] = Field(default_factory=list)

