"""Kubernetes manifest heuristics used by the mock scanner.

Parses every YAML document with PyYAML, extracts the pod template, and applies a
small set of container-security checks modelled on the Checkov K8S policies.
Line numbers are resolved against the original source text so the UI can point at
the offending line.
"""

from __future__ import annotations

import re
from typing import Any

import yaml

from app.models.enums import Severity
from app.services.scanner.tf_checks import RawFinding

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

SENSITIVE_CAPABILITIES = {
    "ALL",
    "SYS_ADMIN",
    "NET_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "DAC_READ_SEARCH",
    "CHOWN",
}


class _Doc:
    """One YAML document plus helpers to resolve source line numbers."""

    def __init__(self, data: dict[str, Any], source_lines: list[str], start_line: int, end_line: int):
        self.data = data
        self.source_lines = source_lines
        self.start_line = start_line  # 1-based
        self.end_line = end_line

    @property
    def kind(self) -> str:
        return str(self.data.get("kind") or "Unknown")

    @property
    def name(self) -> str:
        metadata = self.data.get("metadata") or {}
        name = metadata.get("name") if isinstance(metadata, dict) else None
        return str(name or "unnamed")

    @property
    def address(self) -> str:
        return f"{self.kind}/{self.name}"

    def line_of(self, pattern: str, default: int | None = None, start_at: int | None = None) -> int:
        """1-based line number of the first match inside this document.

        ``start_at`` restricts the search to lines after that (1-based) line, which
        keeps container-level rules from matching the pod metadata above them.
        """
        regex = re.compile(pattern)
        first = max(self.start_line, start_at or self.start_line) - 1
        for index in range(first, min(self.end_line, len(self.source_lines))):
            if regex.search(self.source_lines[index]):
                return index + 1
        return default or self.start_line

    def snippet(self) -> str:
        return "\n".join(self.source_lines[self.start_line - 1 : self.end_line]).rstrip()


def _dig(data: Any, path: tuple[str, ...]) -> Any:
    current = data
    for key in path:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def _truthy(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


def check_kubernetes(source: str) -> list[RawFinding]:
    """Run every Kubernetes rule against every document in ``source``."""
    lines = source.splitlines()

    try:
        documents = [doc for doc in yaml.safe_load_all(source) if isinstance(doc, dict)]
    except yaml.YAMLError:
        # A broken manifest cannot be checked; the real scanner reports the syntax
        # error, and here we simply return no findings rather than crashing a scan.
        return []

    if not documents:
        return []

    # Find the first source line of every document so we can bound the line search.
    doc_starts: list[int] = []
    try:
        for node in yaml.compose_all(source):
            doc_starts.append(node.start_mark.line + 1 if node is not None else 1)
    except yaml.YAMLError:
        doc_starts = []
    if len(doc_starts) != len(documents):
        doc_starts = [1] * len(documents)

    findings: list[RawFinding] = []
    for index, data in enumerate(documents):
        start = doc_starts[index]
        end = doc_starts[index + 1] - 1 if index + 1 < len(doc_starts) else len(lines)
        doc = _Doc(data, lines, start, max(start, end))
        findings.extend(_check_document(doc))
    return findings


def _check_document(doc: _Doc) -> list[RawFinding]:
    findings: list[RawFinding] = []
    pod_path = POD_SPEC_PATHS.get(doc.kind)
    if pod_path is None:
        # Services, Ingresses, NetworkPolicies, ConfigMaps ... carry no pod spec.
        return findings
    pod_spec = _dig(doc.data, pod_path) or {}
    if not isinstance(pod_spec, dict) or not pod_spec:
        return findings

    pod_ctx = pod_spec.get("securityContext") or {}
    if not isinstance(pod_ctx, dict):
        pod_ctx = {}

    # ---- CKV_K8S_23: pod must not run as root ----
    pod_run_as_non_root = _truthy(pod_ctx.get("runAsNonRoot"))
    pod_run_as_user = pod_ctx.get("runAsUser")
    if not pod_run_as_non_root:
        findings.append(
            RawFinding(
                rule_id="CKV_K8S_23",
                severity=Severity.HIGH if pod_run_as_user in (0, "0") else Severity.MEDIUM,
                title="Pod may run as the root user (runAsNonRoot is not set)",
                line_start=doc.line_of(r"securityContext:", doc.start_line),
                line_end=doc.line_of(r"containers:", doc.start_line),
                resource=doc.address,
                snippet=doc.snippet(),
            )
        )

    # ---- host namespaces ----
    for flag, rule_id, title in (
        ("hostNetwork", "CKV_K8S_6", "Pod shares the host network namespace"),
        ("hostPID", "CKV_K8S_8", "Pod shares the host PID namespace"),
        ("hostIPC", "CKV_K8S_9", "Pod shares the host IPC namespace"),
    ):
        if _truthy(pod_spec.get(flag)):
            findings.append(
                RawFinding(
                    rule_id=rule_id,
                    severity=Severity.HIGH,
                    title=title,
                    line_start=doc.line_of(rf"^\s*{flag}:\s*true"),
                    line_end=doc.line_of(rf"^\s*{flag}:\s*true"),
                    resource=doc.address,
                    snippet=doc.snippet(),
                )
            )

    # ---- hostPath volumes ----
    volumes = pod_spec.get("volumes") or []
    if isinstance(volumes, list):
        for volume in volumes:
            if isinstance(volume, dict) and isinstance(volume.get("hostPath"), dict):
                host_path = volume["hostPath"].get("path", "")
                findings.append(
                    RawFinding(
                        rule_id="CKV_K8S_28",
                        severity=Severity.HIGH,
                        title="Container mounts a hostPath volume from the node filesystem",
                        line_start=doc.line_of(r"hostPath:"),
                        line_end=doc.line_of(rf"path:\s*{re.escape(str(host_path))}") if host_path else doc.line_of(r"hostPath:"),
                        resource=doc.address,
                        snippet=doc.snippet(),
                    )
                )

    containers = pod_spec.get("containers") or []
    if not isinstance(containers, list):
        containers = []
    for container in containers:
        if isinstance(container, dict):
            findings.extend(_check_container(doc, container, pod_ctx))

    return findings


def _check_container(doc: _Doc, container: dict[str, Any], pod_ctx: dict[str, Any]) -> list[RawFinding]:
    findings: list[RawFinding] = []
    name = str(container.get("name") or "container")
    ctx = container.get("securityContext") or {}
    if not isinstance(ctx, dict):
        ctx = {}
    image = str(container.get("image") or "")

    # Everything below must be searched *inside* the containers section, otherwise
    # pod/deployment metadata lines (``name:``) would win the match.
    containers_line = doc.line_of(r"^\s*containers:", doc.start_line)
    container_anchor = doc.line_of(
        r"^\s*-?\s*name:\s*" + re.escape(name) + r"\s*$",
        containers_line,
        start_at=containers_line,
    )
    # Rules about a missing attribute point at the container definition itself.
    if image:
        container_anchor = doc.line_of(
            r"image:\s*" + re.escape(image), container_anchor, start_at=containers_line
        )

    def add(
        rule_id: str,
        severity: Severity,
        title: str,
        pattern: str,
        end_pattern: str | None = None,
    ) -> None:
        """Record a container finding, pointing at the real line when possible."""
        start = doc.line_of(pattern, container_anchor)
        end = doc.line_of(end_pattern or pattern, start)
        findings.append(
            RawFinding(
                rule_id=rule_id,
                severity=severity,
                title=f"{title} (container '{name}')",
                line_start=start,
                line_end=max(start, end),
                resource=doc.address,
                snippet=doc.snippet(),
            )
        )

    # ---- CKV_K8S_16: privileged container ----
    if _truthy(ctx.get("privileged")):
        add(
            "CKV_K8S_16",
            Severity.CRITICAL,
            "Container runs in privileged mode",
            r"privileged:\s*true",
            r"^\s*securityContext:",
        )

    # ---- CKV_K8S_20: allowPrivilegeEscalation ----
    if ctx.get("allowPrivilegeEscalation") is not False:
        add(
            "CKV_K8S_20",
            Severity.MEDIUM,
            "Container allows privilege escalation",
            r"^\s*securityContext:",
            r"privileged:",
        )

    # ---- CKV_K8S_30: dangerous capabilities ----
    capabilities = ctx.get("capabilities") or {}
    added_caps: list[str] = []
    if isinstance(capabilities, dict):
        raw_add = capabilities.get("add") or []
        if isinstance(raw_add, list):
            added_caps = [str(item).upper() for item in raw_add]
    risky = sorted(set(added_caps) & SENSITIVE_CAPABILITIES)
    if risky:
        add(
            "CKV_K8S_30",
            Severity.HIGH,
            f"Container adds dangerous Linux capabilities ({', '.join(risky)})",
            r"capabilities:",
            r"add:",
        )

    # ---- CKV_K8S_15: read-only root filesystem ----
    if ctx.get("readOnlyRootFilesystem") is not True:
        add(
            "CKV_K8S_15",
            Severity.LOW,
            "Container root filesystem is writable",
            r"^\s*securityContext:",
        )

    # ---- CKV_K8S_23 (container level): explicit runAsUser 0 ----
    if ctx.get("runAsUser") in (0, "0"):
        add(
            "CKV_K8S_23_USER",
            Severity.HIGH,
            "Container explicitly runs as UID 0 (root)",
            r"runAsUser:\s*0\b",
        )

    # ---- CKV_K8S_11 / 12 / 13: resource limits ----
    resources = container.get("resources") or {}
    limits = resources.get("limits") if isinstance(resources, dict) else None
    limits = limits if isinstance(limits, dict) else {}
    if not limits.get("cpu"):
        add(
            "CKV_K8S_11",
            Severity.MEDIUM,
            "Container has no CPU limit",
            r"^\s*resources:",
            r"^\s*limits:" if "limits" in (resources or {}) else r"^\s*resources:",
        )
    if not limits.get("memory"):
        add(
            "CKV_K8S_12",
            Severity.HIGH,
            "Container has no memory limit",
            r"^\s*resources:",
            r"^\s*limits:" if "limits" in (resources or {}) else r"^\s*resources:",
        )

    # ---- CKV_K8S_43: image tag ----
    if image and (image.endswith(":latest") or ":" not in image.rsplit("/", 1)[-1]):
        add(
            "CKV_K8S_43",
            Severity.LOW,
            "Container image is not pinned to an immutable tag or digest",
            rf"image:\s*{re.escape(image.split(':')[0])}",
        )

    # ---- CKV_K8S_37: seccomp profile ----
    if not (ctx.get("seccompProfile") or pod_ctx.get("seccompProfile")):
        add(
            "CKV_K8S_37",
            Severity.LOW,
            "Container does not use a seccomp profile",
            r"^\s*securityContext:",
        )

    return findings
