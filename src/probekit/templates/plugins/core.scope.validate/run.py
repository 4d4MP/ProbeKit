from __future__ import annotations

import ipaddress


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def run(ctx) -> None:
    issues = []
    for target in ctx.engagement.targets:
        if " " in target:
            issues.append(f"Target contains whitespace: {target}")
        if target.count(".") == 0 and not _is_ip(target):
            issues.append(f"Target does not look like a domain or IP: {target}")

    if issues:
        for issue in issues:
            ctx.finding("low", None, {"issue": issue})
    else:
        ctx.finding("info", None, {"status": "Scope targets validated"})
