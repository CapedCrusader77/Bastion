"""Scanner rule metadata and capability provider."""

from importlib.metadata import version as get_pkg_version
from typing import List, Optional
from app.models.response import RuleInfo, RulesResponse

# Representative sample of standard built-in Checkov rules for Terraform and Kubernetes
SAMPLE_RULES = [
    RuleInfo(
        rule_id="CKV_AWS_20",
        framework="terraform",
        title="S3 Bucket has an ACL defined which allows public READ access",
        description="Public read ACL exposes bucket data to unauthorized anonymous users worldwide.",
        severity="HIGH",
    ),
    RuleInfo(
        rule_id="CKV_AWS_19",
        framework="terraform",
        title="Ensure all data stored in the S3 bucket is securely encrypted at rest",
        description="S3 buckets should enforce server-side encryption with KMS or AES256.",
        severity="HIGH",
    ),
    RuleInfo(
        rule_id="CKV_AWS_21",
        framework="terraform",
        title="Ensure all data stored in the S3 bucket has versioning enabled",
        description="Bucket versioning protects against accidental file overwrites and deletions.",
        severity="LOW",
    ),
    RuleInfo(
        rule_id="CKV2_AWS_6",
        framework="terraform",
        title="Ensure that S3 bucket has a Public Access block",
        description="Public access block configuration prevents public policies or ACLs from being attached.",
        severity="HIGH",
    ),
    RuleInfo(
        rule_id="CKV_K8S_16",
        framework="kubernetes",
        title="Containers should not run with privileged access",
        description="Privileged containers have root capabilities on the host node kernel.",
        severity="CRITICAL",
    ),
    RuleInfo(
        rule_id="CKV_K8S_17",
        framework="kubernetes",
        title="Containers should not share the host process ID namespace",
        description="Sharing host PID allows container processes to view and signal host processes.",
        severity="HIGH",
    ),
    RuleInfo(
        rule_id="CKV_K8S_19",
        framework="kubernetes",
        title="Containers should not share the host network namespace",
        description="Sharing the host network namespace exposes host network interfaces directly to container.",
        severity="HIGH",
    ),
    RuleInfo(
        rule_id="CKV_K8S_20",
        framework="kubernetes",
        title="Containers should not run with allowPrivilegeEscalation",
        description="Prevents processes from gaining more privileges than their parent process.",
        severity="MEDIUM",
    ),
    RuleInfo(
        rule_id="CKV_K8S_11",
        framework="kubernetes",
        title="CPU limits should be set",
        description="Resource limits prevent resource exhaustion and Denial of Service on worker nodes.",
        severity="LOW",
    ),
]


def get_scanner_version() -> str:
    """Retrieve installed Checkov version string via importlib.metadata without loading heavy packages."""
    try:
        return get_pkg_version("checkov")
    except Exception:
        return "3.4.3"


def get_rules_catalog(framework_filter: Optional[str] = None) -> RulesResponse:
    """Return scanner capabilities and catalog of security rules."""
    rules = SAMPLE_RULES
    if framework_filter:
        rules = [r for r in rules if r.framework.lower() == framework_filter.lower()]

    return RulesResponse(
        scanner="checkov",
        version=get_scanner_version(),
        supported_frameworks=["terraform", "kubernetes"],
        supported_file_extensions=[".tf", ".tfvars", ".yaml", ".yml"],
        severity_levels=["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"],
        sample_rules=rules,
    )
