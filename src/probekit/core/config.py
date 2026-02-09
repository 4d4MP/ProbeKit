from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class PolicyLimits:
    max_concurrent_actions: int = 10
    timeout_seconds: float = 3.0
    max_actions_per_session: int | None = None


@dataclass(frozen=True)
class PolicyConfirmations:
    require_for: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class EngagementPolicy:
    allowed_risks: list[str]
    allowed_capabilities: list[str]
    tcp_connect_ports: list[int] = field(default_factory=lambda: [80, 443])
    udp_connect_ports: list[int] = field(default_factory=lambda: [53])
    limits: PolicyLimits = field(default_factory=PolicyLimits)
    confirmations: PolicyConfirmations = field(default_factory=PolicyConfirmations)


@dataclass(frozen=True)
class EngagementConfig:
    engagement_id: str
    client: str
    authorised: bool
    notes: str | None
    targets: list[str]
    policy: EngagementPolicy


@dataclass(frozen=True)
class OutputConfig:
    directory: str
    formats: list[str]
    markdown_filename: str
    json_filename: str


def read_yaml(path: Path) -> dict[str, Any]:
    try:
        data = yaml.safe_load(path.read_text())
    except FileNotFoundError as exc:
        raise ConfigError(f"Config file not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {path}: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"Config file {path} must contain a mapping at top level")
    return data


def _require_str(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{field} must be a non-empty string")
    return value


def _require_bool(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{field} must be a boolean")
    return value


def _require_list(value: Any, field: str) -> list:
    if not isinstance(value, list):
        raise ConfigError(f"{field} must be a list")
    return value


def load_engagement(path: Path) -> EngagementConfig:
    data = read_yaml(path)

    engagement = data.get("engagement")
    if not isinstance(engagement, dict):
        raise ConfigError("engagement section is required")

    scope = data.get("scope")
    if not isinstance(scope, list):
        raise ConfigError("scope section must be a list of targets")

    policy_data = data.get("policy")
    if not isinstance(policy_data, dict):
        raise ConfigError("policy section is required")

    engagement_id = _require_str(engagement.get("id"), "engagement.id")
    client = _require_str(engagement.get("client"), "engagement.client")
    authorised = _require_bool(engagement.get("authorised"), "engagement.authorised")
    notes = engagement.get("notes")
    if notes is not None and not isinstance(notes, str):
        raise ConfigError("engagement.notes must be a string if provided")

    targets = _require_list(scope, "scope")
    targets = [_require_str(target, "scope[]") for target in targets]
    if not targets:
        raise ConfigError("scope must contain at least one target")

    allowed_risks = _require_list(policy_data.get("allowed_risks"), "policy.allowed_risks")
    allowed_risks = [_require_str(risk, "policy.allowed_risks[]") for risk in allowed_risks]
    allowed_capabilities = _require_list(
        policy_data.get("allowed_capabilities"), "policy.allowed_capabilities"
    )
    allowed_capabilities = [
        _require_str(cap, "policy.allowed_capabilities[]") for cap in allowed_capabilities
    ]

    tcp_connect_ports = _parse_ports(
        policy_data.get("tcp_connect_ports", [80, 443]),
        "policy.tcp_connect_ports",
    )
    udp_connect_ports = _parse_ports(
        policy_data.get("udp_connect_ports", [53]),
        "policy.udp_connect_ports",
    )

    limits_data = policy_data.get("limits", {})
    if limits_data is None:
        limits_data = {}
    if not isinstance(limits_data, dict):
        raise ConfigError("policy.limits must be a mapping")

    max_concurrent_actions = limits_data.get(
        "max_concurrent_actions",
        policy_data.get("max_concurrency", policy_data.get("max_concurrent_actions", 10)),
    )
    if not isinstance(max_concurrent_actions, int) or max_concurrent_actions <= 0:
        raise ConfigError("policy.limits.max_concurrent_actions must be a positive integer")

    timeout_seconds = limits_data.get(
        "timeout_seconds",
        policy_data.get("timeout_seconds", 3.0),
    )
    if not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
        raise ConfigError("policy.limits.timeout_seconds must be a positive number")

    max_actions_per_session = limits_data.get(
        "max_actions_per_session",
        policy_data.get("max_actions_per_session"),
    )
    if max_actions_per_session is not None and (
        not isinstance(max_actions_per_session, int) or max_actions_per_session <= 0
    ):
        raise ConfigError("policy.limits.max_actions_per_session must be a positive integer")

    confirmations_data = policy_data.get("confirmations", {})
    if confirmations_data is None:
        confirmations_data = {}
    if not isinstance(confirmations_data, dict):
        raise ConfigError("policy.confirmations must be a mapping")
    require_for = confirmations_data.get("require_for", [])
    if not isinstance(require_for, list):
        raise ConfigError("policy.confirmations.require_for must be a list")
    require_for = [_require_str(item, "policy.confirmations.require_for[]") for item in require_for]

    policy = EngagementPolicy(
        allowed_risks=allowed_risks,
        allowed_capabilities=allowed_capabilities,
        tcp_connect_ports=tcp_connect_ports,
        udp_connect_ports=udp_connect_ports,
        limits=PolicyLimits(
            max_concurrent_actions=max_concurrent_actions,
            timeout_seconds=float(timeout_seconds),
            max_actions_per_session=max_actions_per_session,
        ),
        confirmations=PolicyConfirmations(require_for=require_for),
    )

    return EngagementConfig(
        engagement_id=engagement_id,
        client=client,
        authorised=authorised,
        notes=notes,
        targets=targets,
        policy=policy,
    )


def _parse_ports(value: Any, field: str) -> list[int]:
    ports = _require_list(value, field)
    if not ports:
        raise ConfigError(f"{field} must be a non-empty list")
    parsed: set[int] = set()
    for item in ports:
        if isinstance(item, int):
            _validate_port(item, field)
            parsed.add(item)
            continue
        if isinstance(item, str):
            text = item.strip()
            if "-" in text:
                start_text, end_text = text.split("-", 1)
                try:
                    start = int(start_text)
                    end = int(end_text)
                except ValueError as exc:
                    raise ConfigError(f"{field} range must be numeric") from exc
                if start > end:
                    raise ConfigError(f"{field} range start must be <= end")
                _validate_port(start, field)
                _validate_port(end, field)
                for port in range(start, end + 1):
                    parsed.add(port)
            else:
                try:
                    port = int(text)
                except ValueError as exc:
                    raise ConfigError(f"{field} entries must be ints or ranges") from exc
                _validate_port(port, field)
                parsed.add(port)
            continue
        raise ConfigError(f"{field} entries must be ints or ranges")
    return sorted(parsed)


def _validate_port(port: int, field: str) -> None:
    if port <= 0 or port > 65535:
        raise ConfigError(f"{field} must contain valid port ints")


def load_output_config(path: Path) -> OutputConfig:
    data = read_yaml(path)
    output = data.get("output")
    if not isinstance(output, dict):
        raise ConfigError("output section is required")

    directory = output.get("directory", "output")
    directory = _require_str(directory, "output.directory")

    formats = output.get("formats", ["markdown", "json"])
    if not isinstance(formats, list) or not formats:
        raise ConfigError("output.formats must be a non-empty list")
    formats = [_require_str(fmt, "output.formats[]").lower() for fmt in formats]

    markdown = output.get("markdown", {})
    if not isinstance(markdown, dict):
        raise ConfigError("output.markdown must be a mapping")
    markdown_filename = _require_str(
        markdown.get("filename", "report.md"), "output.markdown.filename"
    )

    json_conf = output.get("json", {})
    if not isinstance(json_conf, dict):
        raise ConfigError("output.json must be a mapping")
    json_filename = _require_str(json_conf.get("filename", "report.json"), "output.json.filename")

    return OutputConfig(
        directory=directory,
        formats=formats,
        markdown_filename=markdown_filename,
        json_filename=json_filename,
    )
