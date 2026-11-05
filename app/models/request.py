"""Request schemas and enumerations for scanning operations."""

from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


class FrameworkType(str, Enum):
    """Supported Infrastructure-as-Code frameworks."""
    TERRAFORM = "terraform"
    KUBERNETES = "kubernetes"
    AUTO = "auto"


class SeverityLevel(str, Enum):
    """Standardized vulnerability severity levels."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


class ScanOptions(BaseModel):
    """Optional scan parameters supplied alongside the uploaded file."""
    framework: FrameworkType = Field(
        default=FrameworkType.AUTO,
        description="Explicit framework or 'auto' to infer from file extension"
    )
    severity_threshold: Optional[SeverityLevel] = Field(
        default=None,
        description="Filter findings to only return issues at or above this severity"
    )
    include_passed: bool = Field(
        default=False,
        description="Whether to include PASSED checks (default false, returns only FAILED)"
    )

