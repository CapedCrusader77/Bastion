"""Deterministic code fixers.

Given the vulnerable snippet (plus its rule), these functions produce a real,
corrected version of the code. They are used by the offline rule-based fallback
*and* as the safety net when an LLM returns unusable code, so a finding never
reaches the dashboard without a before/after pair.

Terraform fixers work on the text block (regex + careful insertion before the
closing brace); Kubernetes fixers load the YAML document, mutate the pod spec and
re-serialise it, which guarantees the "after" snippet is still valid YAML.
"""

from __future__ import annotations

import re
from typing import Any, Callable

import yaml

from app.models.enums import FileType


# --------------------------------------------------------------------------- #
# Terraform helpers
# --------------------------------------------------------------------------- #
def _insert_into_block(snippet: str, new_lines: list[str]) -> str:
    """Insert ``new_lines`` just before the block's final closing brace."""
    lines = snippet.rstrip("\n").split("\n")
    for index in range(len(lines) - 1, -1, -1):
        if lines[index].strip() == "}":
            indent = " " * (len(lines[index]) - len(lines[index].lstrip()) + 2)
            block = [indent + line if line else line for line in new_lines]
            return "\n".join(lines[:index] + block + lines[index:])
    # No closing brace found (fragment): append, indented for readability.
    return snippet.rstrip("\n") + "\n" + "\n".join("  " + line for line in new_lines)


def _append_resource(snippet: str, resource: str) -> str:
    """Append a companion resource after the vulnerable block."""
    return snippet.rstrip("\n") + "\n\n" + resource.strip("\n") + "\n"


def _set_attr(snippet: str, attr: str, value: str) -> str:
    """Replace ``attr = <anything>`` with the safe value, or insert it.

    The original indentation and ``=`` alignment are preserved so the fixed code
    stays terraform-fmt friendly.
    """
    pattern = re.compile(rf"^(\s*{re.escape(attr)}\s*=\s*)(?:.*)$", re.MULTILINE)
    if pattern.search(snippet):
        return pattern.sub(lambda m: f"{m.group(1)}{value}", snippet, count=1)
    return _insert_into_block(snippet, [f"{attr} = {value}"])


def _bucket_name(snippet: str) -> str:
    match = re.search(r'resource\s+"aws_s3_bucket"\s+"([^"]+)"', snippet)
    if match:
        return f"aws_s3_bucket.{match.group(1)}.id"
    match = re.search(r'^\s*bucket\s*=\s*"([^"]+)"', snippet, re.MULTILINE)
    if match:
        return f'"{match.group(1)}"'
    return '"REPLACE_WITH_BUCKET_ID"'


def _tf_public_acl(snippet: str) -> str:
    fixed = _set_attr(snippet, "acl", '"private"')
    return _append_resource(
        fixed,
        """
resource "aws_s3_bucket_public_access_block" "this" {
  bucket                  = aws_s3_bucket.assets.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
""",
    )


def _tf_s3_encryption(snippet: str) -> str:
    return _append_resource(
        snippet,
        f"""
resource "aws_s3_bucket_server_side_encryption_configuration" "this" {{
  bucket = {_bucket_name(snippet)}

  rule {{
    apply_server_side_encryption_by_default {{
      sse_algorithm     = "aws:kms"
      kms_master_key_id = "alias/aws/s3"
    }}
    bucket_key_enabled = true
  }}
}}
""",
    )


def _tf_s3_logging(snippet: str) -> str:
    return _append_resource(
        snippet,
        f"""
resource "aws_s3_bucket_logging" "this" {{
  bucket        = {_bucket_name(snippet)}
  target_bucket = "REPLACE_WITH_LOG_BUCKET_NAME"
  target_prefix = "log/"
}}
""",
    )


def _tf_s3_versioning(snippet: str) -> str:
    return _append_resource(
        snippet,
        f"""
resource "aws_s3_bucket_versioning" "this" {{
  bucket = {_bucket_name(snippet)}

  versioning_configuration {{
    status = "Enabled"
  }}
}}
""",
    )


def _tf_public_access_block(snippet: str) -> str:
    fixed = snippet
    for flag in (
        "block_public_acls",
        "block_public_policy",
        "ignore_public_acls",
        "restrict_public_buckets",
    ):
        fixed = _set_attr(fixed, flag, "true")
    return fixed


def _tf_security_group(snippet: str) -> str:
    """Replace world-open CIDRs with a private range and explain it inline."""
    fixed = re.sub(r'"(0\.0\.0\.0/0|::/0)"', '"10.0.0.0/16"', snippet)
    if "10.0.0.0/16" not in fixed:
        # No CIDR literal at all: insert a private ingress block.
        fixed = _insert_into_block(
            fixed,
            [
                "ingress {",
                '  description = "HTTPS from the private network only"',
                "  from_port   = 443",
                "  to_port     = 443",
                '  protocol    = "tcp"',
                '  cidr_blocks = ["10.0.0.0/16"]',
                "}",
            ],
        )
    return fixed


def _tf_db_public(snippet: str) -> str:
    return _set_attr(snippet, "publicly_accessible", "false")


def _tf_db_encrypted(snippet: str) -> str:
    fixed = _set_attr(snippet, "storage_encrypted", "true")
    if "kms_key_id" not in fixed:
        fixed = _insert_into_block(fixed, ['kms_key_id = "alias/aws/rds"'])
    return fixed


def _tf_db_deletion_protection(snippet: str) -> str:
    return _set_attr(snippet, "deletion_protection", "true")


def _tf_imdsv2(snippet: str) -> str:
    if "metadata_options" in snippet:
        fixed = re.sub(r"http_tokens\s*=\s*\"[^\"]*\"", 'http_tokens = "required"', snippet)
        if "http_tokens" not in fixed:
            fixed = _insert_into_block(fixed, ['http_tokens = "required"'])
        return fixed
    return _insert_into_block(
        snippet,
        [
            "metadata_options {",
            '  http_endpoint = "enabled"',
            '  http_tokens   = "required"',
            "  http_put_response_hop_limit = 1",
            "}",
        ],
    )


def _tf_ebs_encryption(snippet: str) -> str:
    if "root_block_device" in snippet:
        return re.sub(
            r"encrypted\s*=\s*(false|true)",
            "encrypted = true",
            snippet,
            count=1,
        )
    return _insert_into_block(
        snippet,
        [
            "root_block_device {",
            "  encrypted   = true",
            '  kms_key_id  = "alias/aws/ebs"',
            "  volume_size = 20",
            "}",
        ],
    )


def _tf_public_subnet(snippet: str) -> str:
    return _set_attr(snippet, "map_public_ip_on_launch", "false")


def _tf_iam_least_privilege(snippet: str) -> str:
    return """resource "aws_iam_policy" "scoped" {
  name        = "scoped-access-policy"
  description = "Least-privilege access to a single bucket"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:ListBucket"]
        Resource = ["arn:aws:s3:::REPLACE_WITH_BUCKET", "arn:aws:s3:::REPLACE_WITH_BUCKET/*"]
      }
    ]
  })
}
"""


TERRAFORM_FIXERS: dict[str, Callable[[str], str]] = {
    "CKV_AWS_20": _tf_public_acl,
    "CKV_AWS_53": _tf_public_access_block,
    "CKV_AWS_19": _tf_s3_encryption,
    "CKV_AWS_18": _tf_s3_logging,
    "CKV_AWS_21": _tf_s3_versioning,
    "CKV_AWS_23": _tf_security_group,
    "CKV_AWS_23_WEB": _tf_security_group,
    "CKV_AWS_24": _tf_security_group,
    "CKV_AWS_25": _tf_security_group,
    "CKV_AWS_17": _tf_db_public,
    "CKV_AWS_16": _tf_db_encrypted,
    "CKV_AWS_293": _tf_db_deletion_protection,
    "CKV_AWS_79": _tf_imdsv2,
    "CKV_AWS_8": _tf_ebs_encryption,
    "CKV_AWS_130": _tf_public_subnet,
    "CKV_AWS_1": _tf_iam_least_privilege,
}


# --------------------------------------------------------------------------- #
# Kubernetes helpers
# --------------------------------------------------------------------------- #
POD_SPEC_PATHS: dict[str, tuple[str, ...]] = {
    "Pod": ("spec",),
    "Deployment": ("spec", "template", "spec"),
    "StatefulSet": ("spec", "template", "spec"),
    "DaemonSet": ("spec", "template", "spec"),
    "ReplicaSet": ("spec", "template", "spec"),
    "ReplicationController": ("spec", "template", "spec"),
    "Job": ("spec", "template", "spec"),
    "CronJob": ("spec", "jobTemplate", "spec", "template", "spec"),
}


def _pod_spec(doc: dict[str, Any]) -> dict[str, Any] | None:
    current: Any = doc
    for key in POD_SPEC_PATHS.get(str(doc.get("kind")), ()):
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current if isinstance(current, dict) else None


def _containers(pod_spec: dict[str, Any]) -> list[dict[str, Any]]:
    containers = pod_spec.get("containers")
    if not isinstance(containers, list):
        return []
    return [c for c in containers if isinstance(c, dict)]


def _container_ctx(container: dict[str, Any]) -> dict[str, Any]:
    ctx = container.get("securityContext")
    if not isinstance(ctx, dict):
        ctx = {}
        container["securityContext"] = ctx
    return ctx


def _pod_ctx(pod_spec: dict[str, Any]) -> dict[str, Any]:
    ctx = pod_spec.get("securityContext")
    if not isinstance(ctx, dict):
        ctx = {}
        pod_spec["securityContext"] = ctx
    return ctx


def _apply_k8s(snippet: str, mutate: Callable[[dict[str, Any], dict[str, Any]], None]) -> str | None:
    """Load the YAML, apply ``mutate(doc, pod_spec)``, return the new YAML text."""
    try:
        doc = yaml.safe_load(snippet)
    except yaml.YAMLError:
        return None
    if not isinstance(doc, dict):
        return None
    pod_spec = _pod_spec(doc)
    if pod_spec is None:
        return None
    mutate(doc, pod_spec)
    return yaml.safe_dump(doc, sort_keys=False, default_flow_style=False, width=100).rstrip() + "\n"


def _k8s_privileged(doc: dict[str, Any], pod_spec: dict[str, Any]) -> None:
    for container in _containers(pod_spec):
        _container_ctx(container)["privileged"] = False


def _k8s_no_escalation(doc: dict[str, Any], pod_spec: dict[str, Any]) -> None:
    for container in _containers(pod_spec):
        _container_ctx(container)["allowPrivilegeEscalation"] = False


def _k8s_non_root(doc: dict[str, Any], pod_spec: dict[str, Any]) -> None:
    ctx = _pod_ctx(pod_spec)
    ctx["runAsNonRoot"] = True
    ctx["runAsUser"] = 10001
    ctx["runAsGroup"] = 10001
    ctx["fsGroup"] = 10001
    for container in _containers(pod_spec):
        c_ctx = _container_ctx(container)
        c_ctx["runAsNonRoot"] = True
        c_ctx["runAsUser"] = 10001


def _k8s_no_hostpath(doc: dict[str, Any], pod_spec: dict[str, Any]) -> None:
    volumes = pod_spec.get("volumes")
    if isinstance(volumes, list):
        for volume in volumes:
            if isinstance(volume, dict) and "hostPath" in volume:
                volume.pop("hostPath", None)
                volume["emptyDir"] = {"sizeLimit": "64Mi"}


def _k8s_resource_limits(doc: dict[str, Any], pod_spec: dict[str, Any]) -> None:
    for container in _containers(pod_spec):
        resources = container.get("resources")
        if not isinstance(resources, dict):
            resources = {}
            container["resources"] = resources
        limits = resources.get("limits")
        if not isinstance(limits, dict):
            limits = {}
            resources["limits"] = limits
        limits.setdefault("cpu", "500m")
        limits.setdefault("memory", "512Mi")
        requests = resources.get("requests")
        if not isinstance(requests, dict):
            requests = {}
            resources["requests"] = requests
        requests.setdefault("cpu", "100m")
        requests.setdefault("memory", "128Mi")


def _k8s_pinned_image(doc: dict[str, Any], pod_spec: dict[str, Any]) -> None:
    for container in _containers(pod_spec):
        image = str(container.get("image") or "")
        if not image:
            continue
        base, _, tag = image.rpartition(":")
        if not base or "/" in tag:  # no tag at all (registry port case included)
            container["image"] = f"{image}:1.0.0"
        elif tag == "latest":
            container["image"] = f"{base}:1.0.0"


def _k8s_drop_capabilities(doc: dict[str, Any], pod_spec: dict[str, Any]) -> None:
    for container in _containers(pod_spec):
        ctx = _container_ctx(container)
        ctx["capabilities"] = {"drop": ["ALL"]}


def _k8s_seccomp(doc: dict[str, Any], pod_spec: dict[str, Any]) -> None:
    for container in _containers(pod_spec):
        _container_ctx(container)["seccompProfile"] = {"type": "RuntimeDefault"}


def _k8s_read_only_root(doc: dict[str, Any], pod_spec: dict[str, Any]) -> None:
    for container in _containers(pod_spec):
        _container_ctx(container)["readOnlyRootFilesystem"] = True
        mounts = container.get("volumeMounts")
        if not isinstance(mounts, list):
            mounts = []
            container["volumeMounts"] = mounts
        if not any(isinstance(m, dict) and m.get("mountPath") == "/tmp" for m in mounts):
            mounts.append({"name": "tmp", "mountPath": "/tmp"})
    volumes = pod_spec.get("volumes")
    if not isinstance(volumes, list):
        volumes = []
        pod_spec["volumes"] = volumes
    if not any(isinstance(v, dict) and v.get("name") == "tmp" for v in volumes):
        volumes.append({"name": "tmp", "emptyDir": {"sizeLimit": "64Mi"}})


def _k8s_host_namespace(flag: str) -> Callable[[dict[str, Any], dict[str, Any]], None]:
    def _mutate(_doc: dict[str, Any], pod_spec: dict[str, Any]) -> None:
        pod_spec[flag] = False

    return _mutate


KUBERNETES_FIXERS: dict[str, Callable[[str], str | None]] = {
    "CKV_K8S_16": lambda s: _apply_k8s(s, _k8s_privileged),
    "CKV_K8S_20": lambda s: _apply_k8s(s, _k8s_no_escalation),
    "CKV_K8S_23": lambda s: _apply_k8s(s, _k8s_non_root),
    "CKV_K8S_23_USER": lambda s: _apply_k8s(s, _k8s_non_root),
    "CKV_K8S_28": lambda s: _apply_k8s(s, _k8s_no_hostpath),
    "CKV_K8S_11": lambda s: _apply_k8s(s, _k8s_resource_limits),
    "CKV_K8S_12": lambda s: _apply_k8s(s, _k8s_resource_limits),
    "CKV_K8S_13": lambda s: _apply_k8s(s, _k8s_resource_limits),
    "CKV_K8S_43": lambda s: _apply_k8s(s, _k8s_pinned_image),
    "CKV_K8S_30": lambda s: _apply_k8s(s, _k8s_drop_capabilities),
    "CKV_K8S_37": lambda s: _apply_k8s(s, _k8s_seccomp),
    "CKV_K8S_15": lambda s: _apply_k8s(s, _k8s_read_only_root),
    "CKV_K8S_6": lambda s: _apply_k8s(s, _k8s_host_namespace("hostNetwork")),
    "CKV_K8S_8": lambda s: _apply_k8s(s, _k8s_host_namespace("hostPID")),
    "CKV_K8S_9": lambda s: _apply_k8s(s, _k8s_host_namespace("hostIPC")),
}


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #
GENERIC_KUBERNETES_FIX = """# Hardened pod spec - apply to the workload's pod template
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: app
      image: registry.example.com/app:1.0.0
      securityContext:
        privileged: false
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      resources:
        limits:
          cpu: "500m"
          memory: "512Mi"
"""

GENERIC_TERRAFORM_FIX = """# Apply the missing control to the resource
resource "aws_s3_bucket_public_access_block" "this" {
  bucket                  = aws_s3_bucket.assets.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
"""


def build_fixed_code(
    rule_id: str,
    code_snippet: str,
    file_type: FileType,
    resource: str = "",
) -> str:
    """Return a real corrected snippet, or a canonical safe example as last resort."""
    snippet = (code_snippet or "").rstrip()
    if not snippet:
        return GENERIC_KUBERNETES_FIX if file_type is FileType.KUBERNETES else GENERIC_TERRAFORM_FIX

    if file_type is FileType.TERRAFORM:
        fixer = TERRAFORM_FIXERS.get(rule_id)
        if fixer is not None:
            try:
                fixed = fixer(snippet)
                if fixed.strip() and fixed.strip() != snippet.strip():
                    return fixed.strip() + "\n"
            except Exception:  # noqa: BLE001 - a bad fix must never break a scan
                pass
        return GENERIC_TERRAFORM_FIX

    fixer = KUBERNETES_FIXERS.get(rule_id)
    if fixer is not None:
        try:
            fixed = fixer(snippet)
            if fixed and fixed.strip() != snippet.strip():
                return fixed
        except Exception:  # noqa: BLE001
            pass
    return GENERIC_KUBERNETES_FIX


def has_dedicated_fixer(rule_id: str, file_type: FileType) -> bool:
    """True when we ship a tailored fix for this rule (used by tests)."""
    if file_type is FileType.TERRAFORM:
        return rule_id in TERRAFORM_FIXERS
    return rule_id in KUBERNETES_FIXERS
