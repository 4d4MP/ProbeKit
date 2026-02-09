from __future__ import annotations

from probekit.primitives import DnsResolve


def run(ctx) -> None:
    for target in ctx.engagement.targets:
        primitive = DnsResolve(target=target)
        result = ctx.execute(primitive)
        ctx.finding(
            "info",
            target,
            {
                "records": result.data.get("records"),
                "status": result.status,
            },
        )
