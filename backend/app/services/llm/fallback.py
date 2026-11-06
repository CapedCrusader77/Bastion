"""Deterministic, rule-based enrichment (works with no API key at all).

Each entry explains *why* the pattern is dangerous in language a student can
follow, tells a short attack story, and (through ``fixers.py``) returns a real
corrected snippet. This is the offline path and also the safety net when a live
LLM returns something unusable.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.models.enums import FileType
from app.schemas.finding import LLMEnrichment, ScannerFinding
from app.services.llm.fixers import build_fixed_code, has_dedicated_fixer


@dataclass(frozen=True)
class RuleKnowledge:
    explanation: str
    attack_scenario: str
    fix_explanation: str


# --------------------------------------------------------------------------- #
# Terraform rules
# --------------------------------------------------------------------------- #
TERRAFORM_RULES: dict[str, RuleKnowledge] = {
    "CKV_AWS_20": RuleKnowledge(
        explanation=(
            "This S3 bucket is created with a public ACL, which means anyone on the internet "
            "can read (or write, with public-read-write) the files inside it. Storage buckets "
            "usually hold backups, uploads and customer data, and a public bucket is one of the "
            "most common ways data leaks by accident."
        ),
        attack_scenario=(
            "An attacker enumerates bucket names with a wordlist and finds this one. They list "
            "every object and download customer files, invoices or database dumps without ever "
            "touching your application. With write access they can also overwrite your assets "
            "and serve malicious content from your domain."
        ),
        fix_explanation=(
            "Set the ACL to private and add an aws_s3_bucket_public_access_block that blocks "
            "all four public-access paths, so a future misconfiguration cannot re-open the "
            "bucket by accident."
        ),
    ),
    "CKV_AWS_53": RuleKnowledge(
        explanation=(
            "The public access block exists but one or more of its switches is false, so S3 is "
            "still allowed to expose this bucket through ACLs or a bucket policy."
        ),
        attack_scenario=(
            "A developer later attaches a bucket policy with a wildcard principal. Because the "
            "public access block does not restrict public buckets, the policy takes effect "
            "immediately and the bucket becomes world readable."
        ),
        fix_explanation=(
            "Turn all four settings on: block_public_acls, block_public_policy, "
            "ignore_public_acls and restrict_public_buckets."
        ),
    ),
    "CKV_AWS_19": RuleKnowledge(
        explanation=(
            "Objects in this bucket are stored without server-side encryption, so the data sits "
            "on disk in plain text. If a disk, snapshot or backup is exposed, the contents are "
            "immediately readable."
        ),
        attack_scenario=(
            "An attacker gains read access to a snapshot or to the underlying storage layer "
            "(for example through a misconfigured IAM role). Without encryption the files are "
            "usable straight away, with no key to steal."
        ),
        fix_explanation=(
            "Add an aws_s3_bucket_server_side_encryption_configuration rule using aws:kms so "
            "every object is encrypted at rest with a managed key."
        ),
    ),
    "CKV_AWS_18": RuleKnowledge(
        explanation=(
            "Access logging is off, so there is no record of who read or changed objects in this "
            "bucket. Without logs you cannot tell whether data was taken or when."
        ),
        attack_scenario=(
            "An attacker copies the bucket contents quietly. During the investigation there is "
            "no access log to reconstruct what was taken, so the breach scope stays unknown and "
            "notification obligations are missed."
        ),
        fix_explanation=(
            "Attach an aws_s3_bucket_logging resource pointing at a dedicated, private log "
            "bucket."
        ),
    ),
    "CKV_AWS_21": RuleKnowledge(
        explanation=(
            "Versioning is disabled, so overwritten or deleted objects cannot be recovered. "
            "Ransomware and accidental deletes become permanent."
        ),
        attack_scenario=(
            "An attacker with write access overwrites every object with garbage. Because no "
            "previous versions exist, the data cannot be restored and the company has to rely on "
            "an older off-site backup, if one exists."
        ),
        fix_explanation=(
            "Add an aws_s3_bucket_versioning resource with status Enabled so previous object "
            "versions are retained."
        ),
    ),
    "CKV_AWS_23": RuleKnowledge(
        explanation=(
            "This security group allows traffic from 0.0.0.0/0 on all ports, which means the "
            "whole internet can reach every port on the attached instances. A security group "
            "should only allow the ports and sources the service actually needs."
        ),
        attack_scenario=(
            "An attacker runs a port scan against the instance's public IP, finds databases, "
            "admin panels and debug endpoints exposed, and starts password guessing or exploits "
            "an unpatched service."
        ),
        fix_explanation=(
            "Replace 0.0.0.0/0 with the private CIDR range that really needs access and restrict "
            "the port range to the single port the service listens on."
        ),
    ),
    "CKV_AWS_23_WEB": RuleKnowledge(
        explanation=(
            "A web port is reachable from every IP address. Even for HTTP/HTTPS this widens the "
            "attack surface to the entire internet and to scanners."
        ),
        attack_scenario=(
            "A bot continuously probes the endpoint for known framework vulnerabilities and "
            "default admin paths. Since the port is open to everyone, the attacker does not need "
            "any prior knowledge of your network."
        ),
        fix_explanation=(
            "Restrict cidr_blocks to your load balancer or CDN ranges instead of 0.0.0.0/0."
        ),
    ),
    "CKV_AWS_24": RuleKnowledge(
        explanation=(
            "SSH (port 22) is open to 0.0.0.0/0, so anyone can attempt to log in to the server. "
            "Internet-facing SSH is attacked within minutes of a port being opened."
        ),
        attack_scenario=(
            "An attacker brute-forces or credential-stuffs the SSH service using leaked "
            "username/password pairs. Once in, they install crypto-mining software or pivot to "
            "the rest of the VPC."
        ),
        fix_explanation=(
            "Limit SSH to a VPN or bastion CIDR (for example 10.10.0.0/16) and prefer AWS "
            "Systems Manager Session Manager so the port can stay closed."
        ),
    ),
    "CKV_AWS_25": RuleKnowledge(
        explanation=(
            "RDP (port 3389) is open to the internet. Remote Desktop is a favourite target for "
            "ransomware operators because a successful login gives full control of a Windows "
            "host."
        ),
        attack_scenario=(
            "An automated scanner finds the open RDP port and tries known weak credentials. "
            "After logging in, the attacker disables antivirus, deploys ransomware and moves "
            "laterally across the domain."
        ),
        fix_explanation=(
            "Remove the public RDP rule and reach the host through a VPN, a bastion host or "
            "Session Manager instead."
        ),
    ),
    "CKV_AWS_17": RuleKnowledge(
        explanation=(
            "This RDS database is publicly accessible, which gives it a public DNS name and "
            "allows connections from the internet if the security group permits them."
        ),
        attack_scenario=(
            "An attacker discovers the database endpoint and tries common passwords for the "
            "engine. Once connected they dump the customer table and sell it, or drop the "
            "database entirely."
        ),
        fix_explanation=(
            "Set publicly_accessible = false and keep the database in private subnets, reachable "
            "only from the application's security group."
        ),
    ),
    "CKV_AWS_16": RuleKnowledge(
        explanation=(
            "The database storage volume is not encrypted, so the data files, backups and "
            "snapshots are stored as plain text."
        ),
        attack_scenario=(
            "A stolen snapshot or a compromised low-privilege account with snapshot read access "
            "hands the attacker raw database pages, including customer records, with no further "
            "work required."
        ),
        fix_explanation=(
            "Set storage_encrypted = true and, preferably, supply a customer-managed KMS key via "
            "kms_key_id."
        ),
    ),
    "CKV_AWS_293": RuleKnowledge(
        explanation=(
            "Deletion protection is disabled on this database, so a single mistaken command, a "
            "bad apply or a malicious actor can destroy it permanently."
        ),
        attack_scenario=(
            "An attacker who gets limited console access simply issues a delete on the instance. "
            "Without deletion protection the database is gone and recovery depends on a backup "
            "that may not exist."
        ),
        fix_explanation=("Set deletion_protection = true and keep a non-zero backup_retention_period."),
    ),
    "CKV_AWS_79": RuleKnowledge(
        explanation=(
            "The instance does not require IMDSv2, so any process on the machine can request the "
            "instance's temporary IAM credentials over HTTP without extra protection."
        ),
        attack_scenario=(
            "An attacker exploits a server-side request forgery (SSRF) bug in the web app and "
            "asks the metadata service for credentials. IMDSv1 answers with valid AWS keys, "
            "which the attacker then uses to call the AWS API."
        ),
        fix_explanation=(
            'Add metadata_options { http_tokens = "required" } so only IMDSv2 session-token '
            "requests are served."
        ),
    ),
    "CKV_AWS_8": RuleKnowledge(
        explanation=(
            "The instance's root EBS volume is not encrypted, so the operating system disk and "
            "everything written to it are stored in plain text."
        ),
        attack_scenario=(
            "A snapshot of the volume is copied to another account by someone with snapshot "
            "permissions. The copied volume is attached to an attacker-controlled instance and "
            "read directly."
        ),
        fix_explanation=(
            "Add a root_block_device block with encrypted = true and a KMS key id."
        ),
    ),
    "CKV_AWS_130": RuleKnowledge(
        explanation=(
            "The subnet automatically assigns public IP addresses to instances launched in it, "
            "so every host in the subnet is directly reachable from the internet."
        ),
        attack_scenario=(
            "A developer launches a temporary debugging instance in the subnet. It receives a "
            "public IP automatically and is discovered by an internet scanner before anyone "
            "remembers to shut it down."
        ),
        fix_explanation=(
            "Set map_public_ip_on_launch = false and put internet-facing resources behind a load "
            "balancer that you control."
        ),
    ),
    "CKV_AWS_1": RuleKnowledge(
        explanation=(
            "This IAM policy allows Action \"*\" on Resource \"*\", which is full administrator "
            "access to the entire AWS account."
        ),
        attack_scenario=(
            "Any principal carrying this policy can create new IAM users, read every bucket and "
            "disable CloudTrail. If the principal is compromised, the attacker effectively owns "
            "the account and can hide the traces."
        ),
        fix_explanation=(
            "List only the actions the workload needs (for example s3:GetObject) and scope "
            "Resource to the specific ARNs."
        ),
    ),
}


# --------------------------------------------------------------------------- #
# Kubernetes rules
# --------------------------------------------------------------------------- #
KUBERNETES_RULES: dict[str, RuleKnowledge] = {
    "CKV_K8S_16": RuleKnowledge(
        explanation=(
            "The container runs in privileged mode. A privileged container gets almost the same "
            "power as a process running directly on the node: it can load kernel modules, change "
            "network settings and read raw disks."
        ),
        attack_scenario=(
            "An attacker exploits a vulnerability in the application and gets a shell inside the "
            "container. Because it is privileged, they mount the host filesystem, read the node's "
            "kubelet credentials and take over every other pod on that node."
        ),
        fix_explanation=(
            "Set privileged: false, drop all capabilities and grant only the individual "
            "capabilities the workload truly needs."
        ),
    ),
    "CKV_K8S_20": RuleKnowledge(
        explanation=(
            "allowPrivilegeEscalation is not disabled, so a process inside the container can gain "
            "more privileges than its parent process (for example through setuid binaries)."
        ),
        attack_scenario=(
            "After exploiting the app, the attacker runs a setuid binary or uses unprivileged "
            "user namespaces to become root inside the container, then abuses root-only kernel "
            "interfaces to escape to the node."
        ),
        fix_explanation=(
            "Set allowPrivilegeEscalation: false and combine it with runAsNonRoot and dropped "
            "capabilities."
        ),
    ),
    "CKV_K8S_23": RuleKnowledge(
        explanation=(
            "The pod does not require a non-root user, so its containers may run as UID 0. Root "
            "inside a container is much closer to root on the node."
        ),
        attack_scenario=(
            "An attacker who compromises the app writes a file into a mounted volume that the "
            "node later executes, or uses root-only kernel features to break out of the container "
            "namespace."
        ),
        fix_explanation=(
            "Set securityContext.runAsNonRoot: true and a concrete runAsUser (for example 10001) "
            "at the pod level so it applies to every container."
        ),
    ),
    "CKV_K8S_23_USER": RuleKnowledge(
        explanation=(
            "The container explicitly sets runAsUser: 0, which means it runs as root. Root can "
            "change file ownership, bind low ports and access kernel interfaces that normal users "
            "cannot."
        ),
        attack_scenario=(
            "After exploiting the service, the attacker has root in the container and can read "
            "every mounted secret, modify binaries used by other pods on a shared volume, and "
            "attempt a container escape."
        ),
        fix_explanation=(
            "Remove runAsUser: 0 and run as a dedicated high UID (10001) with runAsNonRoot: true."
        ),
    ),
    "CKV_K8S_28": RuleKnowledge(
        explanation=(
            "The pod mounts a hostPath volume, which exposes a directory from the node's own "
            "filesystem inside the container. The container can read and often modify the host."
        ),
        attack_scenario=(
            "With /var/run/docker.sock or / mounted, an attacker who compromises the container "
            "starts a new privileged container on the node or edits /etc/cron.d to run code as "
            "root outside Kubernetes entirely."
        ),
        fix_explanation=(
            "Remove the hostPath mount. Use a PersistentVolumeClaim, an emptyDir or a ConfigMap "
            "for data the container needs."
        ),
    ),
    "CKV_K8S_11": RuleKnowledge(
        explanation=(
            "The container has no CPU limit. A single runaway pod can consume all CPU on the node "
            "and starve every other workload, including cluster add-ons."
        ),
        attack_scenario=(
            "An attacker sends a burst of expensive requests, or simply deploys a fork bomb. "
            "Without a CPU limit the pod saturates the node, other services stop responding and "
            "the platform looks like it is down."
        ),
        fix_explanation=(
            'Add resources.limits.cpu (for example "500m") and a matching requests value so the '
            "scheduler can place the pod correctly."
        ),
    ),
    "CKV_K8S_12": RuleKnowledge(
        explanation=(
            "The container has no memory limit. Kubernetes cannot evict it before the node runs "
            "out of memory, so the whole node can be pushed into an OOM crash."
        ),
        attack_scenario=(
            "A memory leak or a deliberately crafted request makes the process grow until the "
            "node is out of memory. The kernel kills unrelated pods, taking down neighbouring "
            "services instead of just this one."
        ),
        fix_explanation=(
            'Add resources.limits.memory (for example "512Mi") and a smaller requests value so '
            "the pod is throttled or evicted on its own."
        ),
    ),
    "CKV_K8S_13": RuleKnowledge(
        explanation=(
            "The container has no memory request, so the scheduler cannot reserve capacity for it "
            "and the node may be overcommitted."
        ),
        attack_scenario=(
            "During a traffic spike the node runs out of memory and the kernel starts killing "
            "pods at random, including pods that were never the problem."
        ),
        fix_explanation='Set resources.requests.memory to the workload\'s normal footprint (for example "128Mi").',
    ),
    "CKV_K8S_43": RuleKnowledge(
        explanation=(
            "The image uses the mutable ':latest' tag (or no tag at all). The same manifest can "
            "pull a completely different image tomorrow, and you cannot tell which build is "
            "really running."
        ),
        attack_scenario=(
            "Someone overwrites the 'latest' image in the registry, either by accident or through "
            "a compromised CI token. The next pod restart pulls code that was never reviewed and "
            "no deployment record shows the change."
        ),
        fix_explanation=(
            "Pin a specific version tag or, better, an image digest (image@sha256:...) so the "
            "deployed artefact is immutable."
        ),
    ),
    "CKV_K8S_30": RuleKnowledge(
        explanation=(
            "The container adds dangerous Linux capabilities such as ALL, SYS_ADMIN or "
            "NET_ADMIN. These capabilities remove most of the isolation between the container "
            "and the host."
        ),
        attack_scenario=(
            "An attacker with a shell in the container uses SYS_ADMIN to mount the host "
            "filesystem, or NET_ADMIN to intercept traffic from other pods on the node."
        ),
        fix_explanation=(
            'Replace capabilities.add with capabilities.drop: ["ALL"] and add back only the '
            "single capability the workload needs."
        ),
    ),
    "CKV_K8S_37": RuleKnowledge(
        explanation=(
            "No seccomp profile is set, so the container may call every Linux system call, "
            "including ones a normal application never uses."
        ),
        attack_scenario=(
            "The attacker uses rarely-needed syscalls to run kernel exploits that a default "
            "seccomp profile would have blocked outright."
        ),
        fix_explanation=(
            "Set securityContext.seccompProfile.type: RuntimeDefault (or a custom Localhost "
            "profile) to block unused system calls."
        ),
    ),
    "CKV_K8S_15": RuleKnowledge(
        explanation=(
            "The container's root filesystem is writable, so an attacker who gets code execution "
            "can drop tooling, modify binaries and persist inside the container."
        ),
        attack_scenario=(
            "After exploiting the app, the attacker downloads a crypto-miner into /tmp and keeps "
            "it running. Because the root filesystem is writable the malware survives restarts of "
            "the process."
        ),
        fix_explanation=(
            "Set readOnlyRootFilesystem: true and mount an emptyDir at /tmp for the paths that "
            "really need to be writable."
        ),
    ),
    "CKV_K8S_6": RuleKnowledge(
        explanation=(
            "The pod uses hostNetwork, so it shares the node's network namespace. It can see and "
            "bind to every port on the host."
        ),
        attack_scenario=(
            "A compromised pod sniffs traffic of other pods on the node or binds a port the host "
            "expects to be reserved, redirecting or intercepting traffic."
        ),
        fix_explanation=(
            "Remove hostNetwork: true and expose the workload with a Service instead."
        ),
    ),
    "CKV_K8S_8": RuleKnowledge(
        explanation=(
            "The pod uses hostPID, so processes inside it can see and signal every process on the "
            "node."
        ),
        attack_scenario=(
            "An attacker with a shell in the pod lists node processes, injects into the kubelet or "
            "another privileged process with ptrace, and escalates to node root."
        ),
        fix_explanation="Remove hostPID: true; debugging should use ephemeral containers instead.",
    ),
    "CKV_K8S_9": RuleKnowledge(
        explanation=(
            "The pod uses hostIPC, sharing the node's inter-process communication namespace with "
            "other processes."
        ),
        attack_scenario=(
            "A compromised pod reads shared memory segments used by other workloads on the node, "
            "leaking their secrets or manipulating their data."
        ),
        fix_explanation="Remove hostIPC: true and keep IPC namespaced per pod.",
    ),
}

RULES: dict[str, RuleKnowledge] = {**TERRAFORM_RULES, **KUBERNETES_RULES}

GENERIC = RuleKnowledge(
    explanation=(
        "The scanner flagged this configuration because it weakens one of the security "
        "baselines for infrastructure code. The highlighted block does not apply the "
        "restrictive setting the baseline expects, so the deployed resource would be more "
        "exposed than it should be. Review the highlighted lines and apply the same control to "
        "the equivalent resource in your own code."
    ),
    attack_scenario=(
        "An attacker who discovers the exposed resource uses it as an entry point: they probe it "
        "for weak configuration, then use the access it grants to reach data or neighbouring "
        "systems. Because the control is missing at deploy time, nothing in the platform stops "
        "the first step."
    ),
    fix_explanation=(
        "Apply the restrictive setting shown in the fixed code, keep it in the same block as the "
        "resource, and re-run the scanner to confirm the finding disappears."
    ),
)


def enrich_fallback(finding: ScannerFinding) -> LLMEnrichment:
    """Build the enrichment payload deterministically from the rule knowledge base."""
    knowledge = RULES.get(finding.rule_id, GENERIC)
    fixed_code = build_fixed_code(
        finding.rule_id, finding.code_snippet, finding.file_type, finding.resource
    )

    fix_explanation = knowledge.fix_explanation
    if not has_dedicated_fixer(finding.rule_id, finding.file_type):
        fix_explanation = (
            "A hardened version of this resource with the control applied: "
            + knowledge.fix_explanation
        )

    return LLMEnrichment(
        explanation=knowledge.explanation,
        attack_scenario=knowledge.attack_scenario,
        fixed_code=fixed_code,
        fix_explanation=fix_explanation,
    )
