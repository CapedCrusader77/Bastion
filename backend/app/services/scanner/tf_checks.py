"""Terraform heuristics used by the mock scanner.

This is intentionally a *mock* of Checkov: it is a small, dependency-free
pattern matcher that produces the same contract shape as the real scanner, with
line numbers that point at real source lines. It is never used as a security
guarantee - the real Checkov/Trivy run lives behind ``SCANNER_MODE=http``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.models.enums import Severity


@dataclass
class RawFinding:
    """Scanner-agnostic intermediate finding (before file metadata is attached)."""

    rule_id: str
    severity: Severity
    title: str
    line_start: int
    line_end: int
    resource: str
    snippet: str


@dataclass
class TfBlock:
    """A top-level Terraform block with its source lines."""

    keyword: str  # resource | data | module
    type: str  # e.g. aws_s3_bucket
    name: str  # e.g. assets
    start_index: int  # 0-based index of the opening line
    end_index: int
    lines: list[str] = field(default_factory=list)

    @property
    def address(self) -> str:
        return f"{self.type}.{self.name}"

    @property
    def body(self) -> str:
        return "\n".join(self.lines)

    def find_line(self, pattern: str, default: int | None = None) -> int:
        """1-based line number of the first line in the block matching ``pattern``."""
        regex = re.compile(pattern)
        for offset, line in enumerate(self.lines):
            if regex.search(line):
                return self.start_index + offset + 1
        return (self.start_index + 1) if default is None else default

    def snippet(self, max_lines: int = 60) -> str:
        """The block source, trimmed so reports stay readable."""
        body = self.lines[:max_lines]
        text = "\n".join(body).rstrip()
        if len(self.lines) > max_lines:
            text += "\n  # ... (truncated)"
        return text


BLOCK_START_RE = re.compile(
    r'^\s*(?P<keyword>resource|data|module|provider|terraform|locals|variable|output)\b'
    r'(?P<labels>(?:\s+"[^"]*")*)'
    r'\s*\{'
)


def parse_blocks(source: str) -> list[TfBlock]:
    """Split a Terraform file into brace-balanced top-level blocks.

    Handles nested blocks (``ingress { ... }``), single-line objects, comments and
    heredocs well enough for pattern matching. Unparseable input simply yields the
    blocks found so far - the mock never raises on user content.
    """
    lines = source.splitlines()
    blocks: list[TfBlock] = []
    index = 0
    length = len(lines)

    while index < length:
        match = BLOCK_START_RE.match(lines[index])
        if not match:
            index += 1
            continue

        labels = re.findall(r'"([^"]*)"', match.group("labels") or "")
        keyword = match.group("keyword")
        block_type = labels[0] if labels else keyword
        block_name = labels[1] if len(labels) > 1 else ""

        depth = 0
        cursor = index
        in_heredoc: str | None = None
        while cursor < length:
            line = lines[cursor]
            stripped = line.strip()

            if in_heredoc:
                if stripped.startswith(in_heredoc):
                    in_heredoc = None
                cursor += 1
                continue

            heredoc = re.search(r"<<-?\s*([A-Za-z_]\w*)", line)
            if heredoc:
                in_heredoc = heredoc.group(1)

            # Ignore braces inside strings/comments for depth counting.
            clean = re.sub(r"#[^\n]*", "", line)
            clean = re.sub(r'"(?:[^"\\]|\\.)*"', '""', clean)
            depth += clean.count("{")
            depth -= clean.count("}")
            cursor += 1
            if depth <= 0 and cursor > index:
                break

        blocks.append(
            TfBlock(
                keyword=keyword,
                type=block_type,
                name=block_name,
                start_index=index,
                end_index=min(cursor, length) - 1,
                lines=lines[index:cursor],
            )
        )
        index = max(cursor, index + 1)

    return blocks


def _bool_attr(block: TfBlock, attr: str) -> bool | None:
    """Read a top-level ``attr = true|false`` boolean (None when absent)."""
    match = re.search(rf"^\s*{attr}\s*=\s*(true|false)\b", block.body, re.MULTILINE | re.IGNORECASE)
    if not match:
        return None
    return match.group(1).lower() == "true"


def _has_block(block: TfBlock, name: str) -> bool:
    return re.search(rf"^\s*{name}\s*\{{", block.body, re.MULTILINE) is not None


def _all_cidrs(block: TfBlock) -> list[tuple[int, str]]:
    """Every CIDR literal in the block with its 1-based line number."""
    results: list[tuple[int, str]] = []
    for offset, line in enumerate(block.lines):
        if "cidr_blocks" in line or "ipv6_cidr_blocks" in line:
            for cidr in re.findall(r'"([^"]+)"', line):
                results.append((block.start_index + offset + 1, cidr))
    return results


# S3 hardening is frequently declared as separate satellite resources
# (``aws_s3_bucket_server_side_encryption_configuration`` & friends) instead of
# inline blocks. The mock links them back to the bucket so a hardened bucket is
# not reported as unencrypted.
SATELLITE_RESOURCES: dict[str, str] = {
    "aws_s3_bucket_server_side_encryption_configuration": "encryption",
    "aws_s3_bucket_logging": "logging",
    "aws_s3_bucket_versioning": "versioning",
}

SATELLITE_REF_RE = re.compile(r"aws_s3_bucket\.([A-Za-z0-9_\-]+)\.")


def _collect_bucket_satellites(blocks: list[TfBlock]) -> dict[str, set[str]]:
    """Map ``aws_s3_bucket.<name>`` address -> set of attached hardening features."""
    attached: dict[str, set[str]] = {}
    for block in blocks:
        feature = SATELLITE_RESOURCES.get(block.type)
        if feature is None or block.keyword != "resource":
            continue
        for reference in SATELLITE_REF_RE.finditer(block.body):
            address = f"aws_s3_bucket.{reference.group(1)}"
            attached.setdefault(address, set()).add(feature)
    return attached


def check_terraform(source: str) -> list[RawFinding]:
    """Run every Terraform rule against ``source``."""
    findings: list[RawFinding] = []
    blocks = parse_blocks(source)
    satellites = _collect_bucket_satellites(blocks)

    for block in blocks:
        if block.keyword not in {"resource", "module"}:
            continue
        if block.type == "aws_s3_bucket":
            findings.extend(_check_s3_bucket(block, satellites.get(block.address, set())))
            continue
        handler = _HANDLERS.get(block.type)
        if handler is None:
            continue
        findings.extend(handler(block))

    return findings


# --------------------------------------------------------------------------- S3
def _check_s3_bucket(block: TfBlock, attached: set[str] | None = None) -> list[RawFinding]:
    findings: list[RawFinding] = []
    body = block.body
    attached = attached or set()

    if re.search(r'acl\s*=\s*"public-(read|read-write)"', body):
        findings.append(
            RawFinding(
                rule_id="CKV_AWS_20",
                severity=Severity.CRITICAL,
                title="S3 bucket allows public read/write via ACL",
                line_start=block.find_line(r"acl\s*=\s*\"public"),
                line_end=block.find_line(r"acl\s*=\s*\"public"),
                resource=block.address,
                snippet=block.snippet(),
            )
        )

    if "encryption" not in attached and not _has_block(block, "server_side_encryption_configuration"):
        findings.append(
            RawFinding(
                rule_id="CKV_AWS_19",
                severity=Severity.HIGH,
                title="S3 bucket is not encrypted at rest",
                line_start=block.start_index + 1,
                line_end=min(block.end_index + 1, block.start_index + 6),
                resource=block.address,
                snippet=block.snippet(),
            )
        )

    if "logging" not in attached and not _has_block(block, "logging"):
        findings.append(
            RawFinding(
                rule_id="CKV_AWS_18",
                severity=Severity.LOW,
                title="S3 bucket access logging is disabled",
                line_start=block.start_index + 1,
                line_end=min(block.end_index + 1, block.start_index + 4),
                resource=block.address,
                snippet=block.snippet(),
            )
        )

    if "versioning" not in attached and not _has_block(block, "versioning"):
        findings.append(
            RawFinding(
                rule_id="CKV_AWS_21",
                severity=Severity.LOW,
                title="S3 bucket versioning is disabled",
                line_start=block.start_index + 1,
                line_end=min(block.end_index + 1, block.start_index + 4),
                resource=block.address,
                snippet=block.snippet(),
            )
        )

    return findings


def _check_s3_public_access_block(block: TfBlock) -> list[RawFinding]:
    """A public_access_block that does not block everything is a real finding."""
    flags = {
        "block_public_acls": _bool_attr(block, "block_public_acls"),
        "block_public_policy": _bool_attr(block, "block_public_policy"),
        "ignore_public_acls": _bool_attr(block, "ignore_public_acls"),
        "restrict_public_buckets": _bool_attr(block, "restrict_public_buckets"),
    }
    disabled = [name for name, value in flags.items() if value is False]
    if not disabled:
        return []
    return [
        RawFinding(
            rule_id="CKV_AWS_53",
            severity=Severity.HIGH,
            title="S3 public access block does not block public access",
            line_start=block.find_line(rf"^\s*{disabled[0]}\s*="),
            line_end=block.find_line(rf"^\s*{disabled[0]}\s*="),
            resource=block.address,
            snippet=block.snippet(),
        )
    ]


# ------------------------------------------------------------------ security group
def _check_security_group(block: TfBlock) -> list[RawFinding]:
    findings: list[RawFinding] = []
    cidrs = _all_cidrs(block)
    open_to_world = [(line, cidr) for line, cidr in cidrs if cidr in {"0.0.0.0/0", "::/0"}]

    if not open_to_world:
        return findings

    first_open_line = open_to_world[0][0]
    ports = {
        int(match.group(1))
        for match in re.finditer(r"^\s*from_port\s*=\s*(\d+)", block.body, re.MULTILINE)
    } or {int(match.group(1)) for match in re.finditer(r"from_port\s*=\s*(\d+)", block.body)}

    if 22 in ports:
        findings.append(
            RawFinding(
                rule_id="CKV_AWS_24",
                severity=Severity.CRITICAL,
                title="SSH (port 22) is open to the entire internet",
                line_start=block.find_line(r"from_port\s*=\s*22"),
                line_end=first_open_line,
                resource=block.address,
                snippet=block.snippet(),
            )
        )
    if 3389 in ports:
        findings.append(
            RawFinding(
                rule_id="CKV_AWS_25",
                severity=Severity.CRITICAL,
                title="RDP (port 3389) is open to the entire internet",
                line_start=block.find_line(r"from_port\s*=\s*3389"),
                line_end=first_open_line,
                resource=block.address,
                snippet=block.snippet(),
            )
        )
    if not ports or 0 in ports:
        findings.append(
            RawFinding(
                rule_id="CKV_AWS_23",
                severity=Severity.HIGH,
                title="Security group allows all ports from the internet",
                line_start=block.find_line(r"from_port\s*=\s*0"),
                line_end=first_open_line,
                resource=block.address,
                snippet=block.snippet(),
            )
        )
    if 443 in ports or 80 in ports:
        findings.append(
            RawFinding(
                rule_id="CKV_AWS_23_WEB",
                severity=Severity.MEDIUM,
                title="Web port is reachable from every IP address",
                line_start=first_open_line,
                line_end=first_open_line,
                resource=block.address,
                snippet=block.snippet(),
            )
        )
    return findings


# ----------------------------------------------------------------------- RDS
def _check_db_instance(block: TfBlock) -> list[RawFinding]:
    findings: list[RawFinding] = []
    public = _bool_attr(block, "publicly_accessible")
    if public:
        findings.append(
            RawFinding(
                rule_id="CKV_AWS_17",
                severity=Severity.CRITICAL,
                title="RDS instance is publicly accessible from the internet",
                line_start=block.find_line(r"publicly_accessible\s*=\s*true"),
                line_end=block.find_line(r"publicly_accessible\s*=\s*true"),
                resource=block.address,
                snippet=block.snippet(),
            )
        )

    encrypted = _bool_attr(block, "storage_encrypted")
    if not encrypted:
        findings.append(
            RawFinding(
                rule_id="CKV_AWS_16",
                severity=Severity.HIGH,
                title="RDS instance storage is not encrypted",
                line_start=block.find_line(
                    r"storage_encrypted\s*=", default=block.start_index + 1
                ),
                line_end=block.find_line(
                    r"storage_encrypted\s*=", default=block.start_index + 1
                ),
                resource=block.address,
                snippet=block.snippet(),
            )
        )

    if not re.search(r"^\s*deletion_protection\s*=\s*true", block.body, re.MULTILINE):
        findings.append(
            RawFinding(
                rule_id="CKV_AWS_293",
                severity=Severity.LOW,
                title="RDS deletion protection is disabled",
                line_start=block.start_index + 1,
                line_end=block.start_index + 2,
                resource=block.address,
                snippet=block.snippet(),
            )
        )
    return findings


# -------------------------------------------------------------------- EC2 / network
def _check_instance(block: TfBlock) -> list[RawFinding]:
    findings: list[RawFinding] = []
    if not re.search(r"metadata_options\s*\{", block.body):
        findings.append(
            RawFinding(
                rule_id="CKV_AWS_79",
                severity=Severity.MEDIUM,
                title="EC2 instance does not enforce IMDSv2",
                line_start=block.start_index + 1,
                line_end=min(block.end_index + 1, block.start_index + 5),
                resource=block.address,
                snippet=block.snippet(),
            )
        )
    if not re.search(r"root_block_device\s*\{", block.body) or not re.search(
        r"encrypted\s*=\s*true", block.body
    ):
        findings.append(
            RawFinding(
                rule_id="CKV_AWS_8",
                severity=Severity.MEDIUM,
                title="EC2 root EBS volume is not encrypted",
                line_start=block.start_index + 1,
                line_end=block.start_index + 3,
                resource=block.address,
                snippet=block.snippet(),
            )
        )
    return findings


def _check_subnet(block: TfBlock) -> list[RawFinding]:
    if _bool_attr(block, "map_public_ip_on_launch") is True:
        return [
            RawFinding(
                rule_id="CKV_AWS_130",
                severity=Severity.MEDIUM,
                title="Subnet assigns public IP addresses automatically",
                line_start=block.find_line(r"map_public_ip_on_launch\s*=\s*true"),
                line_end=block.find_line(r"map_public_ip_on_launch\s*=\s*true"),
                resource=block.address,
                snippet=block.snippet(),
            )
        ]
    return []


def _check_iam_policy(block: TfBlock) -> list[RawFinding]:
    if re.search(r'Action\s*=\s*"\*"', block.body) and re.search(r'Resource\s*=\s*"\*"', block.body):
        return [
            RawFinding(
                rule_id="CKV_AWS_1",
                severity=Severity.HIGH,
                title="IAM policy grants full administrative access",
                line_start=block.find_line(r"Action\s*=\s*\"\*\""),
                line_end=block.find_line(r"Resource\s*=\s*\"\*\""),
                resource=block.address,
                snippet=block.snippet(),
            )
        ]
    return []


_HANDLERS = {
    "aws_s3_bucket": _check_s3_bucket,
    "aws_s3_bucket_public_access_block": _check_s3_public_access_block,
    "aws_security_group": _check_security_group,
    "aws_security_group_rule": _check_security_group,
    "aws_db_instance": _check_db_instance,
    "aws_rds_cluster": _check_db_instance,
    "aws_instance": _check_instance,
    "aws_subnet": _check_subnet,
    "aws_iam_policy": _check_iam_policy,
}
