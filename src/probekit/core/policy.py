from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable
from urllib.parse import urlparse
import ipaddress

from probekit.core.config import EngagementConfig


class PolicyError(RuntimeError):
    pass


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str | None = None


def check_plugin_allowed(engagement: EngagementConfig, risk: str, capabilities: Iterable[str]) -> None:
    if risk not in engagement.policy.allowed_risks:
        raise PolicyError(f"Risk '{risk}' is not allowed by policy")
    for capability in capabilities:
        if capability not in engagement.policy.allowed_capabilities:
            raise PolicyError(f"Capability '{capability}' is not allowed by policy")


def ensure_live_authorized(engagement: EngagementConfig) -> None:
    if not engagement.authorised:
        raise PolicyError("Live mode requires engagement.authorised = true")


def _normalize_target(target: str) -> str:
    return target.strip().lower().rstrip(".")


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _is_ip_network(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def target_in_scope(target: str, scope_targets: list[str]) -> bool:
    parsed = urlparse(target)
    host = parsed.hostname if parsed.hostname else target
    host = _normalize_target(host)

    scope_normalized = [_normalize_target(item) for item in scope_targets]

    if _is_ip(host):
        ip_value = ipaddress.ip_address(host)
        for item in scope_normalized:
            if _is_ip_network(item):
                if ip_value in ipaddress.ip_network(item, strict=False):
                    return True
            elif host == item:
                return True
        return False

    for item in scope_normalized:
        if _is_ip_network(item):
            continue
        if host == item:
            return True
        if host.endswith(f".{item}"):
            return True
    return False
