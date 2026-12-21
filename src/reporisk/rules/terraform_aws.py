"""AWS Terraform detection (RR004-RR008): for now RR005 and RR006.

Rules read literal values only, through the helpers in `parsers/terraform.py`.
An unknown value, such as `var.x`, never produces a finding.
"""

from __future__ import annotations

from collections.abc import Iterator

from reporisk.config import Config
from reporisk.models import Finding, Location, Severity, make_finding
from reporisk.parsers.terraform import (
    TerraformBlock,
    literal_int,
    literal_str,
    literal_strs,
    nested_blocks,
    parse_terraform,
    policy_document,
)
from reporisk.rules.base import Rule
from reporisk.rules.secrets import _redact_line
from reporisk.walker import SourceFile

OPEN_CIDRS = ("0.0.0.0/0", "::/0")
SENSITIVE_PORTS = (22, 3389)  # SSH and RDP
ALL_PROTOCOLS = ("-1", "all")
PORT_PROTOCOLS = ("tcp", "6", "udp", "17")
IAM_POLICY_TYPES = (
    "aws_iam_policy",
    "aws_iam_role_policy",
    "aws_iam_user_policy",
    "aws_iam_group_policy",
)


def _is_terraform(source: SourceFile) -> bool:
    return source.rel_path.endswith(".tf")


def _protocol(value: object) -> str | None:
    """A literal protocol name or number as a lowercase string, else None."""
    number = literal_int(value)
    if number is not None:
        return str(number)
    name = literal_str(value)
    return None if name is None else name.lower()


def _exposed_ports(rule: dict, protocol_key: str) -> str | None:
    """Describe the sensitive ports an ingress rule covers, or None if there are none."""
    protocol = _protocol(rule.get(protocol_key))
    if protocol in ALL_PROTOCOLS:
        return "all ports"
    if protocol not in PORT_PROTOCOLS:
        return None
    first, last = literal_int(rule.get("from_port")), literal_int(rule.get("to_port"))
    if first is None or last is None:
        return None
    if first <= 0 and last >= 65535:
        return "all ports"
    ports = [str(port) for port in SENSITIVE_PORTS if first <= port <= last]
    if not ports:
        return None
    return f"port{'s' if len(ports) > 1 else ''} {', '.join(ports)}"


def _open_cidrs(rule: dict, keys: tuple[str, ...]) -> list[str]:
    """The whole-internet CIDRs written literally under any of the keys."""
    found = {cidr for key in keys for cidr in literal_strs(rule.get(key))}
    return [cidr for cidr in OPEN_CIDRS if cidr in found]


def _ingress_rules(block: TerraformBlock) -> list[tuple[str, dict, str, tuple[str, ...]]]:
    """A block's ingress rules, as (label, values, protocol key, CIDR keys)."""
    if block.kind != "resource":
        return []
    name = _redact_line(block.name)
    cidr_lists = ("cidr_blocks", "ipv6_cidr_blocks")
    if block.type == "aws_security_group":
        return [
            (f'Security group "{name}" ingress #{number}', ingress, "protocol", cidr_lists)
            for number, ingress in enumerate(nested_blocks(block.body, "ingress"), start=1)
        ]
    label = f'Security group rule "{name}"'
    if block.type == "aws_security_group_rule":
        if literal_str(block.body.get("type")) != "ingress":
            return []
        return [(label, block.body, "protocol", cidr_lists)]
    if block.type == "aws_vpc_security_group_ingress_rule":
        return [(label, block.body, "ip_protocol", ("cidr_ipv4", "cidr_ipv6"))]
    return []


def _header_snippet(line: str) -> str:
    """A block's header, without anything written after its `{`."""
    # Redact before cutting, so a secret is never cut into an unrecognisable part.
    return _redact_line(line).partition("{")[0].rstrip()


def _check_open_security_group(source: SourceFile, config: Config) -> Iterator[Finding]:
    """RR005: one finding per ingress rule open to the internet on a sensitive port."""
    blocks, _ = parse_terraform(source.text)  # A broken file has no blocks.
    lines = source.text.split("\n")
    for block in blocks:
        snippet = None
        for label, rule, protocol_key, cidr_keys in _ingress_rules(block):
            cidrs = _open_cidrs(rule, cidr_keys)
            ports = _exposed_ports(rule, protocol_key)
            if not cidrs or ports is None:
                continue
            # Once per block: its header can be a very long line.
            if snippet is None:
                snippet = _header_snippet(lines[block.line - 1])
            yield make_finding(
                rule_id=OPEN_SECURITY_GROUP_RULE.id,
                title=OPEN_SECURITY_GROUP_RULE.title,
                severity=OPEN_SECURITY_GROUP_RULE.severity,
                location=Location(source.rel_path, block.line, 1),
                message=f"{label} is open to {', '.join(cidrs)} on {ports}.",
                snippet=snippet,
            )


OPEN_SECURITY_GROUP_RULE = Rule(
    id="RR005",
    title="Security group open to the world",
    severity=Severity.HIGH,
    description="A security group lets the whole internet reach SSH, RDP or every port.",
    remediation="Limit the ingress CIDR blocks to known addresses, and open only needed ports.",
    check=_check_open_security_group,
    applies_to=_is_terraform,
)


def _policy_statements(label: str, policy: object) -> list[tuple[str, object, object, object]]:
    """A JSON policy's statements, as (label, effect, actions, resources)."""
    document = policy_document(policy)
    if document is None:
        return []
    value = document.get("Statement")
    # IAM accepts a single statement without the list around it.
    statements = [value] if isinstance(value, dict) else nested_blocks(document, "Statement")
    return [
        (
            f"{label} statement #{number}",
            statement.get("Effect"),
            statement.get("Action"),
            statement.get("Resource"),
        )
        for number, statement in enumerate(statements, start=1)
    ]


def _iam_statements(block: TerraformBlock) -> list[tuple[str, object, object, object]]:
    """The IAM permission statements a block defines, as (label, effect, actions, resources)."""
    name = _redact_line(block.name)
    if block.kind == "data":
        if block.type != "aws_iam_policy_document":
            return []
        return [
            (
                f'Policy document "{name}" statement #{number}',
                statement.get("effect", "Allow"),  # Terraform's default.
                statement.get("actions"),
                statement.get("resources"),
            )
            for number, statement in enumerate(nested_blocks(block.body, "statement"), start=1)
        ]
    if block.type in IAM_POLICY_TYPES:
        return _policy_statements(f'IAM policy "{name}"', block.body.get("policy"))
    if block.type == "aws_iam_role":
        return [
            statement
            for number, inline in enumerate(nested_blocks(block.body, "inline_policy"), start=1)
            for statement in _policy_statements(
                f'IAM role "{name}" inline policy #{number}', inline.get("policy")
            )
        ]
    return []


def _check_iam_wildcard(source: SourceFile, config: Config) -> Iterator[Finding]:
    """RR006: one finding per statement allowing every action on every resource."""
    blocks, _ = parse_terraform(source.text)  # A broken file has no blocks.
    lines = source.text.split("\n")
    for block in blocks:
        snippet = None
        for label, effect, actions, resources in _iam_statements(block):
            if literal_str(effect) != "Allow":
                continue
            if "*" not in literal_strs(actions) or "*" not in literal_strs(resources):
                continue
            # Once per block: its header can be a very long line.
            if snippet is None:
                snippet = _header_snippet(lines[block.line - 1])
            yield make_finding(
                rule_id=IAM_WILDCARD_RULE.id,
                title=IAM_WILDCARD_RULE.title,
                severity=IAM_WILDCARD_RULE.severity,
                location=Location(source.rel_path, block.line, 1),
                message=f"{label} allows every action on every resource.",
                snippet=snippet,
            )


IAM_WILDCARD_RULE = Rule(
    id="RR006",
    title="IAM wildcard policy",
    severity=Severity.HIGH,
    description="An IAM policy allows every action on every resource.",
    remediation="List only the actions that are needed, and limit them to specific resource ARNs.",
    check=_check_iam_wildcard,
    applies_to=_is_terraform,
)
